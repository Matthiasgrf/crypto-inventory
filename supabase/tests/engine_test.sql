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
grant all on ctx to authenticated, service_role;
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

-- ---------------------------------------------------------------------
-- LeanIX-Integration
-- ---------------------------------------------------------------------
-- Leser darf die Konfiguration nicht ändern
select pg_temp.login('22222222-2222-2222-2222-222222222222');
do $$ begin
  perform public.set_leanix_config((select org from ctx), 'https://eu-10.leanix.net', 'x', array['Application'], true);
  raise exception 'TEST FEHLGESCHLAGEN: Leser darf LeanIX nicht konfigurieren';
exception when insufficient_privilege then null; end $$;

select pg_temp.login('11111111-1111-1111-1111-111111111111');
do $$ begin
  perform public.set_leanix_config((select org from ctx), 'https://evil.example.com', 'x', array['Application'], true);
  raise exception 'TEST FEHLGESCHLAGEN: fremde Adresse akzeptiert';
exception when invalid_parameter_value then null; end $$;
select public.set_leanix_config((select org from ctx), 'https://EU-10.leanix.net/', 'geheim-123', array['Application', 'ITComponent'], true);
select public.set_leanix_config((select org from ctx), 'https://eu-10.leanix.net', null, array['Application', 'ITComponent'], false);
select pg_temp.check((select has_token and base_url = 'https://eu-10.leanix.net' and not enabled from public.integrations), 'LeanIX-Konfiguration gespeichert, Token bleibt erhalten');
do $$ begin
  perform token_secret_id from public.integrations;
  raise exception 'TEST FEHLGESCHLAGEN: Token-Verweis lesbar';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.leanix_get_config((select org from ctx));
  raise exception 'TEST FEHLGESCHLAGEN: leanix_get_config für Nutzer aufrufbar';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.leanix_apply((select org from ctx), '[]');
  raise exception 'TEST FEHLGESCHLAGEN: leanix_apply für Nutzer aufrufbar';
exception when insufficient_privilege then null; end $$;

-- Abgleich wie die Edge Function (service_role, kein Nutzer)
reset role;
set local role service_role;
select set_config('request.jwt.claim.sub', '', true), set_config('request.jwt.claims', '', true);
select pg_temp.check(public.leanix_get_config((select org from ctx)) ->> 'token' = 'geheim-123', 'Edge Function liest Token');
select pg_temp.check((
  select (s ->> 'created')::int = 2 and (s ->> 'adopted')::int = 1 and (s ->> 'renamed')::int = 1 and (s ->> 'archived')::int = 0
  from (select public.leanix_apply((select org from ctx), '[
    {"external_id":"fs-itc-1","external_type":"ITComponent","name":"Webshop","kind":"database","lifecycle":"active","tags":[],"mastered_fields":["name","kind","description","tags","lifecycle","owner"]},
    {"external_id":"fs-app-1","external_type":"Application","name":"Webshop","description":"Online-Shop","owner":"Eva","business_unit":"Vertrieb","kind":"application","criticality":"critical","lifecycle":"active","tags":["Region: EU"],"external_url":"https://eu-10.leanix.net/ws/factsheet/Application/fs-app-1","mastered_fields":["name","kind","description","tags","lifecycle","owner","business_unit","criticality"]},
    {"external_id":"fs-app-2","external_type":"Application","name":"CRM","kind":"application","criticality":"low","tags":[],"mastered_fields":["name","kind","description","tags","lifecycle","owner","business_unit","criticality"]}
  ]'::jsonb) s) x), 'Erster Abgleich: 2 angelegt, 1 übernommen, 1 umbenannt');
select pg_temp.check((select id = (select asset from ctx) and source = 'leanix' and criticality = 'critical' and owner = 'Eva' and data_classification = 'confidential'
                      from public.assets where external_id = 'fs-app-1'), 'Lokales Asset übernommen, lokale Felder bleiben');
select pg_temp.check((select count(*) = 3 from public.crypto_assets where asset_id = (select asset from ctx)), 'Krypto-Assets hängen weiter am übernommenen System');
select pg_temp.check(exists (select 1 from public.assets where external_id = 'fs-itc-1' and name = 'Webshop [IT Component]' and kind = 'database'), 'Namenskollision aufgelöst');
select pg_temp.check((
  select (s ->> 'unchanged')::int = 2 and (s ->> 'archived')::int = 1
  from (select public.leanix_apply((select org from ctx), '[
    {"external_id":"fs-itc-1","external_type":"ITComponent","name":"Webshop","kind":"database","lifecycle":"active","tags":[],"mastered_fields":["name","kind","description","tags","lifecycle","owner"]},
    {"external_id":"fs-app-1","external_type":"Application","name":"Webshop","description":"Online-Shop","owner":"Eva","business_unit":"Vertrieb","kind":"application","criticality":"critical","lifecycle":"active","tags":["Region: EU"],"external_url":"https://eu-10.leanix.net/ws/factsheet/Application/fs-app-1","mastered_fields":["name","kind","description","tags","lifecycle","owner","business_unit","criticality"]}
  ]'::jsonb) s) x), 'Zweiter Abgleich: unverändert, CRM archiviert');
select pg_temp.check((select archived_at is not null from public.assets where external_id = 'fs-app-2'), 'Archiviert statt gelöscht');
do $$ begin
  perform public.leanix_apply((select org from ctx), '[]');
  raise exception 'TEST FEHLGESCHLAGEN: leerer Abgleich hätte alles archiviert';
exception when raise_exception then
  if sqlerrm like 'TEST FEHLGESCHLAGEN%' then raise; end if;
end $$;

-- Nutzer: gemasterte Felder gesperrt, lokale Felder frei
reset role;
set local role authenticated;
select pg_temp.login('11111111-1111-1111-1111-111111111111');
do $$ begin
  update public.assets set name = 'Umbenannt' where external_id = 'fs-app-1';
  raise exception 'TEST FEHLGESCHLAGEN: Name eines LeanIX-Systems geändert';
exception when insufficient_privilege then null; end $$;
do $$ begin
  update public.assets set archived_at = null where external_id = 'fs-app-2';
  raise exception 'TEST FEHLGESCHLAGEN: Archivierung durch Nutzer geändert';
exception when insufficient_privilege then null; end $$;
do $$ begin
  delete from public.assets where external_id = 'fs-app-1';
  raise exception 'TEST FEHLGESCHLAGEN: LeanIX-System gelöscht';
exception when insufficient_privilege then null; end $$;
do $$ begin
  insert into public.assets (org_id, name, source, external_id) select org, 'Fake', 'leanix', 'fs-x' from ctx;
  raise exception 'TEST FEHLGESCHLAGEN: LeanIX-System manuell angelegt';
exception when insufficient_privilege then null; end $$;
update public.assets set environment = 'staging', data_classification = 'internal' where external_id = 'fs-app-1';
update public.assets set criticality = 'high' where external_id = 'fs-itc-1';
select pg_temp.check((select environment = 'staging' from public.assets where external_id = 'fs-app-1'), 'Umgebung im Tool pflegbar');
select pg_temp.check((select criticality = 'high' from public.assets where external_id = 'fs-itc-1'), 'Kritikalität einer IT Component im Tool pflegbar');

-- migrate-post-quantum: Bewertung des Skills wird zum Finding
select pg_temp.check(exists (select 1 from public.policy_rules where code = 'MPQ-FINDING' and severity_field is not null), 'MPQ-Regel angelegt');
insert into public.crypto_assets (org_id, asset_id, asset_type, name, algorithm, primitive, key_size, source, properties, dedup_key)
  select org, asset, 'algorithm', 'RSA-2048 JWT signing', 'RSA', 'signature', 2048, 'migrate-post-quantum',
    '{"mpq":{"fingerprint":"fp1","verdict":"confirmed","title":"JWT tokens signed with RS256","severity":"high","remediation_status":"open","remediation":"Ziel: ML-DSA-65."}}', 'mpq1' from ctx;
insert into public.crypto_assets (org_id, asset_id, asset_type, name, algorithm, source, properties, dedup_key)
  select org, asset, 'algorithm', 'unsicherer Fund', 'ECDH', 'migrate-post-quantum',
    '{"mpq":{"fingerprint":"fp2","verdict":"needs_validation","title":"X","severity":"high","remediation_status":"open"}}', 'mpq2' from ctx;
select pg_temp.check((
  select f.title = 'JWT tokens signed with RS256' and f.severity = 'high' and f.remediation = 'Ziel: ML-DSA-65.' and f.status = 'open'
  from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq1'), 'MPQ-Finding mit Titel, Schwere und Maßnahme aus dem Befund');
select pg_temp.check(not exists (select 1 from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq2'), 'needs_validation erzeugt kein MPQ-Finding');
-- Neubewertung durch den Skill: Schwere sinkt, Finding bleibt dasselbe
update public.crypto_assets set properties = jsonb_set(properties, '{mpq,severity}', '"info"') where dedup_key = 'mpq1';
select pg_temp.check((select count(*) = 1 and bool_and(f.severity = 'info' and f.status = 'open')
  from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq1'), 'MPQ-Schwere wird übernommen, kein zweites Finding');
-- Ungültige Schwere -> Regelschwere
update public.crypto_assets set properties = jsonb_set(properties, '{mpq,severity}', '"bogus"') where dedup_key = 'mpq1';
select pg_temp.check((select f.severity = 'medium' from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq1'), 'ungültige Schwere fällt auf die Regelschwere zurück');
-- Laut Skill behoben -> Finding schließt automatisch
update public.crypto_assets set properties = jsonb_set(properties, '{mpq,remediation_status}', '"remediated"') where dedup_key = 'mpq1';
select pg_temp.check((select f.status = 'resolved' from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq1'), 'behobener MPQ-Befund schließt das Finding');
-- Regeln ohne *_field verhalten sich unverändert
select pg_temp.check((select f.title = r.name from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'WEAK-RSA-2048' and c.dedup_key = 'mpq1'), 'Standardregeln nutzen weiter den Regelnamen');
-- accepted_risk aus der Quelle
create or replace function pg_temp.mpq_status(k text) returns text language sql as $$
  select f.status::text from public.findings f join public.policy_rules r on r.id = f.rule_id join public.crypto_assets c on c.id = f.crypto_asset_id
  where r.code = 'MPQ-FINDING' and c.dedup_key = k $$;
create or replace function pg_temp.mpq_set(k text, st text) returns void language sql as $$
  update public.crypto_assets set properties = jsonb_set(properties, '{mpq,remediation_status}', to_jsonb(st)) where dedup_key = k $$;
insert into public.crypto_assets (org_id, asset_id, asset_type, name, algorithm, key_size, source, properties, dedup_key)
  select org, asset, 'algorithm', 'ERP RSA-1024', 'RSA', 1024, 'migrate-post-quantum',
    '{"mpq":{"fingerprint":"fp3","verdict":"confirmed","title":"ERP","severity":"medium","remediation_status":"accepted_risk"}}', 'mpq3' from ctx;
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'accepted_risk', 'accepted_risk aus der Quelle übernommen');
select pg_temp.check((select notes like 'Risikoakzeptanz%' from public.findings f join public.crypto_assets c on c.id = f.crypto_asset_id join public.policy_rules r on r.id = f.rule_id where r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq3'), 'Notiz zur Risikoakzeptanz');
-- Nutzerentscheidung bleibt bei erneutem Import mit unverändertem Quellstatus
update public.findings f set status = 'open' from public.policy_rules r, public.crypto_assets c
 where r.id = f.rule_id and c.id = f.crypto_asset_id and r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq3';
update public.crypto_assets set properties = jsonb_set(properties, '{mpq,title}', '"ERP neu"') where dedup_key = 'mpq3';
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'open', 'Vom Nutzer geöffnetes Finding bleibt offen');
-- Quelle wechselt: planned -> accepted_risk -> open
select pg_temp.mpq_set('mpq3', 'planned');
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'open', 'planned lässt das Finding offen');
select pg_temp.mpq_set('mpq3', 'accepted_risk');
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'accepted_risk', 'erneute Akzeptanz der Quelle übernommen');
select pg_temp.mpq_set('mpq3', 'open');
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'open', 'zurückgenommene Akzeptanz öffnet das Finding');
-- akzeptiert und dann behoben -> geschlossen
select pg_temp.mpq_set('mpq3', 'accepted_risk');
select pg_temp.mpq_set('mpq3', 'remediated');
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'resolved', 'akzeptierter, dann behobener Befund wird geschlossen');
-- false_positive des Nutzers bleibt
select pg_temp.mpq_set('mpq3', 'open');
update public.findings f set status = 'false_positive' from public.policy_rules r, public.crypto_assets c
 where r.id = f.rule_id and c.id = f.crypto_asset_id and r.code = 'MPQ-FINDING' and c.dedup_key = 'mpq3';
select pg_temp.mpq_set('mpq3', 'accepted_risk');
select pg_temp.check(pg_temp.mpq_status('mpq3') = 'false_positive', 'false_positive wird nicht überschrieben');
do $$ begin
  update public.findings set source_status = 'x';
  raise exception 'TEST FEHLGESCHLAGEN: source_status für Nutzer schreibbar';
exception when insufficient_privilege then null; end $$;
do $$ begin
  perform public.seed_mpq_policies((select org from ctx));
  raise exception 'TEST FEHLGESCHLAGEN: seed_mpq_policies für Nutzer aufrufbar';
exception when insufficient_privilege then null; end $$;

-- Anonym: kein Zugriff
reset role;
set local role anon;
do $$ begin
  perform count(*) from public.crypto_assets;
  raise exception 'TEST FEHLGESCHLAGEN: anon darf nicht lesen';
exception when insufficient_privilege then null; end $$;

select 'ALLE TESTS BESTANDEN' as ergebnis;
rollback;
