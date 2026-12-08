-- Integrationstest für Policy-Engine, RLS und Rechte.
-- Läuft vollständig in einer Transaktion und wird zurückgerollt:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f supabase/tests/engine_test.sql
begin;

insert into auth.users (id, email, raw_user_meta_data) values
  ('11111111-1111-1111-1111-111111111111', 'alice@e2e.invalid', '{"full_name":"Alice"}'),
  ('22222222-2222-2222-2222-222222222222', 'bob@e2e.invalid', '{}');

create or replace function pg_temp.login(p uuid) returns void language plpgsql as $$
begin
  perform set_config('request.jwt.claim.sub', p::text, true);
  perform set_config('request.jwt.claims', json_build_object('sub', p, 'role', 'authenticated')::text, true);
end $$;
create or replace function pg_temp.check(cond boolean, msg text) returns void language plpgsql as $$
begin if not coalesce(cond, false) then raise exception 'TEST FEHLGESCHLAGEN: %', msg; end if; end $$;

create temp table ctx (org uuid, asset uuid) on commit drop;
grant all on ctx to authenticated;
set local role authenticated;

-- Alice legt Organisation an und inventarisiert
select pg_temp.login('11111111-1111-1111-1111-111111111111');
insert into ctx (org) select public.create_organization('E2E Org');
select pg_temp.check((select count(*) from public.policy_rules) >= 30, 'Standardregeln angelegt');
insert into public.assets (org_id, name, environment, data_classification) select org, 'Webshop', 'production', 'confidential' from ctx;
update ctx set asset = (select id from public.assets where name = 'Webshop');

insert into public.crypto_assets (org_id, asset_id, asset_type, name, algorithm, key_size, primitive, dedup_key)
  select org, asset, 'algorithm', 'RSA-1024', 'rsa', 1024, 'pke', 'k1' from ctx;
insert into public.crypto_assets (org_id, asset_id, asset_type, name, protocol_version, cipher_suites, dedup_key)
  select org, asset, 'protocol', 'TLS 1.0 @ shop:443', 'TLS 1.0', array['TLS_RSA_WITH_RC4_128_SHA'], 'k2' from ctx;
insert into public.crypto_assets (org_id, asset_type, name, algorithm, primitive, dedup_key)
  select org, 'algorithm', 'ML-KEM-768', 'Kyber', 'kem', 'k3' from ctx;
insert into public.crypto_assets (org_id, asset_id, asset_type, name, algorithm, key_size, not_before, not_after, signature_algorithm, properties, dedup_key)
  select org, asset, 'certificate', 'CN=shop', 'RSA', 2048, now() - interval '500 days', now() - interval '1 day', 'sha1WithRSAEncryption', '{"self_signed":true}', 'k4' from ctx;

select pg_temp.check((select algorithm = 'RSA' and quantum_status = 'quantum_vulnerable' and risk_score >= 70 from public.crypto_assets where dedup_key = 'k1'), 'RSA-1024 normalisiert, quantenanfällig, hohes Risiko');
select pg_temp.check((select algorithm = 'ML-KEM' and quantum_status = 'quantum_safe' and risk_score = 0 from public.crypto_assets where dedup_key = 'k3'), 'ML-KEM sicher, Risiko 0');
select pg_temp.check(exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id where r.code = 'PQC-HNDL' and c.dedup_key = 'k1'), 'HNDL-Finding für RSA bei vertraulichen Daten');
select pg_temp.check(exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id where r.code = 'PROTO-TLS-OLD'), 'TLS 1.0 erkannt');
select pg_temp.check(exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id where r.code = 'PROTO-WEAK-SUITE'), 'RC4-Suite erkannt');
select pg_temp.check(exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id where r.code = 'CERT-EXPIRED'), 'abgelaufenes Zertifikat erkannt');
select pg_temp.check(exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id where r.code = 'CERT-SELF-SIGNED-PROD'), 'selbstsigniert in Produktion erkannt');

-- Rescan per Upsert behebt das Schlüssellängen-Finding automatisch
insert into public.crypto_assets (org_id, asset_id, asset_type, name, algorithm, key_size, primitive, dedup_key)
  select org, asset, 'algorithm', 'RSA-1024', 'RSA', 4096, 'pke', 'k1' from ctx
  on conflict (org_id, dedup_key) do update set key_size = excluded.key_size, dedup_key = excluded.dedup_key;
select pg_temp.check((select f.status = 'resolved' from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id where r.code = 'WEAK-RSA-1024' and c.dedup_key = 'k1'), 'Finding nach Rescan automatisch behoben');

-- Berechnete Felder sind nicht direkt schreibbar
do $$ begin
  update public.crypto_assets set risk_score = 0;
  raise exception 'TEST FEHLGESCHLAGEN: risk_score darf nicht schreibbar sein';
exception when insufficient_privilege then null; end $$;

-- Regel deaktivieren -> Findings schließen
update public.policy_rules set enabled = false where code = 'PQC-VULNERABLE';
select pg_temp.check(not exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id where r.code = 'PQC-VULNERABLE' and f.status = 'open'), 'Deaktivierte Regel schließt Findings');

select pg_temp.check((public.dashboard_stats((select org from ctx)) ->> 'total_crypto_assets')::int = 4, 'Dashboard zählt 4 Krypto-Assets');
select pg_temp.check((select count(*) from public.audit_log where entity = 'crypto_assets') >= 5, 'Audit-Log protokolliert');

-- Bob (fremd) sieht nichts
select pg_temp.login('22222222-2222-2222-2222-222222222222');
select pg_temp.check((select count(*) from public.crypto_assets) = 0, 'Fremder Benutzer sieht keine Krypto-Assets');
select pg_temp.check((select count(*) from public.findings) = 0, 'Fremder Benutzer sieht keine Findings');
do $$ begin
  perform public.reevaluate_org((select org from ctx));
  raise exception 'TEST FEHLGESCHLAGEN: reevaluate_org ohne Berechtigung';
exception when insufficient_privilege then null; end $$;

-- Alice fügt Bob als Leser hinzu
select pg_temp.login('11111111-1111-1111-1111-111111111111');
select pg_temp.check(public.add_org_member((select org from ctx), 'bob@e2e.invalid', 'viewer') = 'added', 'Bob hinzugefügt');
select pg_temp.check(public.add_org_member((select org from ctx), 'carol@e2e.invalid', 'analyst') = 'invited', 'Carol eingeladen');

select pg_temp.login('22222222-2222-2222-2222-222222222222');
select pg_temp.check((select count(*) from public.crypto_assets) = 4, 'Leser sieht Inventar');
update public.findings set status = 'accepted_risk';
select pg_temp.check((select count(*) from public.findings where status = 'accepted_risk') = 0, 'Leser kann Findings nicht ändern');
do $$ begin
  insert into public.assets (org_id, name) select org, 'Leser-Asset' from ctx;
  raise exception 'TEST FEHLGESCHLAGEN: Leser darf keine Assets anlegen';
exception when insufficient_privilege then null; end $$;

-- Letzter Owner kann nicht entfernt werden
select pg_temp.login('11111111-1111-1111-1111-111111111111');
do $$ begin
  delete from public.org_members where user_id = '11111111-1111-1111-1111-111111111111';
  raise exception 'TEST FEHLGESCHLAGEN: letzter Owner entfernt';
exception when raise_exception then
  if sqlerrm like 'TEST FEHLGESCHLAGEN%' then raise; end if;
end $$;

-- Anonym: kein Zugriff
reset role;
set local role anon;
do $$ begin
  perform count(*) from public.crypto_assets;
  raise exception 'TEST FEHLGESCHLAGEN: anon darf nicht lesen';
exception when insufficient_privilege then null; end $$;

select 'ALLE TESTS BESTANDEN' as ergebnis;
rollback;
