-- =====================================================================
-- CryptoInventory – Funktionen, Trigger, Policy-Engine
-- =====================================================================

-- ---------------------------------------------------------------------
-- Allgemein: updated_at pflegen
-- ---------------------------------------------------------------------
create or replace function public.touch_updated_at()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.updated_at := now();
  return new;
end $$;

create trigger assets_touch before update on public.assets
  for each row execute function public.touch_updated_at();
create trigger policy_rules_touch before update on public.policy_rules
  for each row execute function public.touch_updated_at();
create trigger findings_touch before update on public.findings
  for each row execute function public.touch_updated_at();

-- ---------------------------------------------------------------------
-- Benutzer-Registrierung: Profil anlegen, offene Einladungen annehmen
-- ---------------------------------------------------------------------
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, email, full_name)
  values (new.id, new.email, coalesce(new.raw_user_meta_data ->> 'full_name', split_part(new.email, '@', 1)))
  on conflict (id) do nothing;

  insert into public.org_members (org_id, user_id, role)
  select i.org_id, new.id, i.role
  from public.org_invitations i
  where lower(i.email) = lower(new.email)
  on conflict do nothing;

  delete from public.org_invitations where lower(email) = lower(new.email);
  return new;
end $$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------------------------------------------------------------------
-- Algorithmus-Normalisierung (Synonyme -> kanonischer Name)
-- ---------------------------------------------------------------------
create or replace function public.normalize_algorithm(p text)
returns text language sql immutable set search_path = '' as $$
  select case
    when p is null or btrim(p) = '' then null
    else (
      with n as (select upper(regexp_replace(btrim(p), '[\s_]+', '-', 'g')) as v)
      select case
        when v in ('SHA1', 'SHA-1', 'SHA', 'SHA-160')                 then 'SHA-1'
        when v in ('SHA224', 'SHA-224')                               then 'SHA-224'
        when v in ('SHA256', 'SHA-256', 'SHA2-256')                   then 'SHA-256'
        when v in ('SHA384', 'SHA-384', 'SHA2-384')                   then 'SHA-384'
        when v in ('SHA512', 'SHA-512', 'SHA2-512')                   then 'SHA-512'
        when v ~ '^SHA3-?(224|256|384|512)$'                          then 'SHA3-' || substring(v from '(224|256|384|512)$')
        when v in ('3DES', 'TDES', 'TDEA', 'DESEDE', 'TRIPLEDES', 'TRIPLE-DES', 'DES-EDE', 'DES-EDE3', 'DES3') then '3DES'
        when v in ('RC4', 'ARCFOUR', 'ARC4')                          then 'RC4'
        when v in ('ECDSA', 'EC', 'ECC', 'ECPUBLICKEY', 'ID-ECPUBLICKEY') then 'ECDSA'
        when v in ('ED25519', 'ED448', 'EDDSA')                       then 'EdDSA'
        when v in ('X25519', 'X448', 'ECDH', 'ECDHE')                 then 'ECDH'
        when v in ('DH', 'DHE', 'DIFFIE-HELLMAN', 'FFDH', 'FFDHE')    then 'DH'
        when v in ('RSA', 'RSAENCRYPTION', 'RSASSA-PSS', 'RSA-PSS', 'RSAES-OAEP', 'RSA-OAEP') then 'RSA'
        when v in ('CHACHA20', 'CHACHA20-POLY1305', 'CHACHA')        then 'ChaCha20'
        when v in ('KYBER', 'ML-KEM', 'MLKEM', 'CRYSTALS-KYBER')      then 'ML-KEM'
        when v in ('DILITHIUM', 'ML-DSA', 'MLDSA', 'CRYSTALS-DILITHIUM') then 'ML-DSA'
        when v in ('SPHINCS+', 'SLH-DSA', 'SLHDSA', 'SPHINCSPLUS')    then 'SLH-DSA'
        when v in ('FALCON', 'FN-DSA', 'FNDSA')                       then 'FN-DSA'
        when v ~ '^HMAC-?SHA-?(1|256|384|512)$'                        then 'HMAC-SHA-' || substring(v from '(1|256|384|512)$')
        when v ~ '^AES(-?(128|192|256))?$'                             then 'AES'
        when v in ('MD2', 'MD4', 'MD5', 'DES', 'RC2', 'DSA', 'IDEA', 'SEED', 'CAST5', 'SM2', 'SM3', 'SM4', 'HKDF', 'PBKDF2',
                   'ARGON2', 'ARGON2ID', 'SCRYPT', 'BCRYPT', 'CMAC', 'GMAC', 'POLY1305', 'CAMELLIA', 'ARIA', 'XMSS', 'LMS',
                   'HQC', 'FRODOKEM', 'ECIES', 'ELGAMAL', 'SHAKE128', 'SHAKE256', 'BLAKE2B', 'BLAKE2S', 'BLAKE3') then v
        when v = 'BLOWFISH'                                           then 'Blowfish'
        else btrim(p)
      end from n
    )
  end
$$;

-- ---------------------------------------------------------------------
-- Quanten-Einstufung eines Krypto-Assets
-- ---------------------------------------------------------------------
create or replace function public.classify_quantum(
  p_type public.crypto_asset_type, p_algorithm text, p_key_size integer,
  p_primitive text, p_cipher_suites text[], p_properties jsonb
) returns public.quantum_status
language plpgsql immutable set search_path = '' as $$
declare
  a text := upper(coalesce(p_algorithm, ''));
  suites text := upper(coalesce(array_to_string(p_cipher_suites, ' '), '') || ' ' || coalesce(p_properties ->> 'key_exchange', '') || ' ' || coalesce(p_properties ->> 'groups', ''));
begin
  if p_type = 'library' then
    return 'not_applicable';
  end if;

  if p_type = 'protocol' then
    if suites ~ '(MLKEM|KYBER)' then return 'hybrid'; end if;
    if suites ~ '(ECDHE|DHE|RSA|ECDH|X25519|SECP|DIFFIE|CURVE25519|SSH-)' then return 'quantum_vulnerable'; end if;
    return 'unknown';
  end if;

  -- Hybride Verfahren (klassisch + PQC)
  if a ~ '(X25519|X448|P256|P384|SECP).*(MLKEM|ML-KEM|KYBER)' or a ~ '(MLKEM|ML-KEM|KYBER).*(X25519|P256|P384)'
     or coalesce(p_properties ->> 'hybrid', 'false') = 'true' then
    return 'hybrid';
  end if;

  -- Post-Quanten-Verfahren
  if a ~ '^(ML-KEM|ML-DSA|SLH-DSA|FN-DSA|XMSS|LMS|HSS|FRODOKEM|HQC|CLASSIC-MCELIECE|BIKE)' then
    return 'quantum_safe';
  end if;

  -- Durch Shor gebrochene asymmetrische Verfahren
  if a ~ '^(RSA|DSA|DH|ECDH|ECDSA|EDDSA|ECC|ELGAMAL|ECIES|ECMQV|SM2|GOST)' then
    return 'quantum_vulnerable';
  end if;

  -- Symmetrische Verfahren / Hashes: Grover halbiert die Sicherheit
  if a in ('AES', 'CAMELLIA', 'ARIA', 'SM4', 'TWOFISH', 'SERPENT') then
    return case when coalesce(p_key_size, 0) >= 128 then 'quantum_safe' when p_key_size is null then 'unknown' else 'quantum_vulnerable' end;
  end if;
  if a = 'ChaCha20' or a ~ '^(SHA-256|SHA-384|SHA-512|SHA3-|SHAKE|BLAKE2|BLAKE3|HMAC-SHA-(256|384|512)|HKDF|PBKDF2|ARGON2|SCRYPT|BCRYPT|POLY1305|GMAC|CMAC|KMAC)' then
    return 'quantum_safe';
  end if;
  if a ~ '^(MD2|MD4|MD5|SHA-1|DES|3DES|RC2|RC4|BLOWFISH|IDEA|SEED|CAST)' then
    -- klassisch bereits unsicher; Quantenbetrachtung nicht relevant
    return 'not_applicable';
  end if;

  if p_primitive in ('signature', 'pke', 'kem', 'key-agree') then
    return 'unknown';
  end if;
  return 'unknown';
end $$;

-- ---------------------------------------------------------------------
-- BEFORE-Trigger für Krypto-Assets: normalisieren, einstufen, dedup_key
-- ---------------------------------------------------------------------
create or replace function public.crypto_assets_before_write()
returns trigger language plpgsql set search_path = '' as $$
begin
  new.algorithm := public.normalize_algorithm(new.algorithm);
  new.quantum_status := public.classify_quantum(
    new.asset_type, new.algorithm, new.key_size, new.primitive, new.cipher_suites, new.properties);

  if new.dedup_key is null or new.dedup_key = '' then
    new.dedup_key := md5(
      new.asset_type::text || '|' || new.name || '|' || coalesce(new.location, '') || '|' ||
      coalesce(new.asset_id::text, '') || '|' || coalesce(new.fingerprint_sha256, '') || '|' ||
      coalesce(new.cert_serial, ''));
  end if;

  if tg_op = 'UPDATE' then
    new.updated_at := now();
    new.first_seen := old.first_seen;
    new.created_at := old.created_at;
    if new.scan_id is distinct from old.scan_id then
      new.last_seen := now();
    end if;
  end if;
  return new;
end $$;

create trigger crypto_assets_before_write
  before insert or update on public.crypto_assets
  for each row execute function public.crypto_assets_before_write();

-- ---------------------------------------------------------------------
-- Policy-Engine
-- ---------------------------------------------------------------------
-- Prüft eine Liste von Bedingungen (UND) gegen eine JSON-Darstellung des Assets.
-- Unterstützte Operatoren: eq, neq, in, not_in, lt, lte, gt, gte, matches,
-- not_matches, exists, not_exists. Felder dürfen Pfade sein ("properties.self_signed").
-- Bei Array-Feldern (cipher_suites, crypto_functions) genügt ein passendes Element.
create or replace function public.rule_matches(p_conditions jsonb, p_row jsonb)
returns boolean language plpgsql immutable set search_path = '' as $$
declare
  c jsonb; op text; v jsonb; actual jsonb; a_text text; v_text text; a_num numeric; v_num numeric;
begin
  if p_conditions is null or jsonb_typeof(p_conditions) <> 'array' or jsonb_array_length(p_conditions) = 0 then
    return false;
  end if;

  for c in select value from jsonb_array_elements(p_conditions) loop
    op := c ->> 'op';
    v := c -> 'value';
    v_text := v #>> '{}';
    actual := p_row #> string_to_array(c ->> 'field', '.');

    if actual is not null and actual = 'null'::jsonb then actual := null; end if;
    if actual is not null and jsonb_typeof(actual) = 'array' and jsonb_array_length(actual) = 0 then actual := null; end if;
    if actual is not null and jsonb_typeof(actual) = 'string' and actual #>> '{}' = '' then actual := null; end if;

    if op = 'exists' then
      if actual is null then return false; end if;
      continue;
    elsif op = 'not_exists' then
      if actual is not null then return false; end if;
      continue;
    end if;

    if actual is null then
      -- Negative Operatoren gelten bei fehlendem Wert als erfüllt
      if op in ('neq', 'not_in', 'not_matches') then continue; end if;
      return false;
    end if;

    if jsonb_typeof(actual) = 'array' then
      if op = 'matches' then
        if not exists (select 1 from jsonb_array_elements_text(actual) e where e ~* v_text) then return false; end if;
      elsif op = 'not_matches' then
        if exists (select 1 from jsonb_array_elements_text(actual) e where e ~* v_text) then return false; end if;
      elsif op in ('in', 'eq') then
        if not exists (
          select 1 from jsonb_array_elements_text(actual) e
          where upper(e) in (select upper(x) from jsonb_array_elements_text(case when jsonb_typeof(v) = 'array' then v else jsonb_build_array(v) end) x)
        ) then return false; end if;
      else
        return false;
      end if;
      continue;
    end if;

    a_text := actual #>> '{}';

    if op in ('lt', 'lte', 'gt', 'gte') then
      if a_text !~ '^-?[0-9]+(\.[0-9]+)?$' or coalesce(v_text, '') !~ '^-?[0-9]+(\.[0-9]+)?$' then
        return false;
      end if;
      a_num := a_text::numeric; v_num := v_text::numeric;
      if op = 'lt'  and not (a_num <  v_num) then return false; end if;
      if op = 'lte' and not (a_num <= v_num) then return false; end if;
      if op = 'gt'  and not (a_num >  v_num) then return false; end if;
      if op = 'gte' and not (a_num >= v_num) then return false; end if;
    elsif op = 'eq' then
      if upper(a_text) <> upper(coalesce(v_text, '')) then return false; end if;
    elsif op = 'neq' then
      if upper(a_text) = upper(coalesce(v_text, '')) then return false; end if;
    elsif op = 'in' then
      if not exists (select 1 from jsonb_array_elements_text(v) x where upper(x) = upper(a_text)) then return false; end if;
    elsif op = 'not_in' then
      if exists (select 1 from jsonb_array_elements_text(v) x where upper(x) = upper(a_text)) then return false; end if;
    elsif op = 'matches' then
      if a_text !~* v_text then return false; end if;
    elsif op = 'not_matches' then
      if a_text ~* v_text then return false; end if;
    else
      return false;
    end if;
  end loop;

  return true;
end $$;

-- Liefert die Auswertungssicht eines Krypto-Assets inkl. virtueller Felder
create or replace function public.crypto_asset_eval_row(p_id uuid)
returns jsonb language sql stable security definer set search_path = '' as $$
  select to_jsonb(ca)
    || jsonb_build_object(
      'days_to_expiry',     case when ca.not_after is not null then floor(extract(epoch from (ca.not_after - now())) / 86400) end,
      'validity_days',      case when ca.not_after is not null and ca.not_before is not null then floor(extract(epoch from (ca.not_after - ca.not_before)) / 86400) end,
      'key_age_days',       case when ca.not_before is not null then floor(extract(epoch from (now() - ca.not_before)) / 86400) end,
      'days_since_seen',    floor(extract(epoch from (now() - ca.last_seen)) / 86400),
      'asset_environment',  a.environment,
      'asset_kind',         a.kind,
      'asset_criticality',  a.criticality,
      'data_classification', a.data_classification
    )
  from public.crypto_assets ca
  left join public.assets a on a.id = ca.asset_id
  where ca.id = p_id;
$$;

create or replace function public.severity_weight(p public.severity)
returns integer language sql immutable set search_path = '' as $$
  select case p when 'critical' then 90 when 'high' then 70 when 'medium' then 45 when 'low' then 20 else 5 end;
$$;

-- Wertet ein Krypto-Asset gegen alle aktiven Regeln seiner Organisation aus
create or replace function public.evaluate_crypto_asset(p_id uuid)
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_row jsonb;
  v_org uuid;
  r record;
  v_matched uuid[] := '{}';
  v_score integer;
begin
  v_row := public.crypto_asset_eval_row(p_id);
  if v_row is null then return; end if;
  v_org := (v_row ->> 'org_id')::uuid;

  for r in select * from public.policy_rules where org_id = v_org and enabled loop
    if public.rule_matches(r.conditions, v_row) then
      v_matched := v_matched || r.id;
      insert into public.findings (org_id, crypto_asset_id, rule_id, severity, title, remediation)
      values (v_org, p_id, r.id, r.severity, r.name, r.remediation)
      on conflict (crypto_asset_id, rule_id) do update
        set severity      = excluded.severity,
            title         = excluded.title,
            remediation   = excluded.remediation,
            last_detected = now(),
            -- automatisch geschlossene Findings werden wieder geöffnet
            status        = case when public.findings.status = 'resolved' then 'open'::public.finding_status else public.findings.status end,
            resolved_at   = case when public.findings.status = 'resolved' then null else public.findings.resolved_at end;
    end if;
  end loop;

  -- Nicht mehr zutreffende Findings automatisch schließen
  update public.findings f
     set status = 'resolved', resolved_at = now()
   where f.crypto_asset_id = p_id
     and f.status in ('open', 'in_progress')
     and not (f.rule_id = any (v_matched));

  -- Risiko-Score: höchste Schwere + Zuschlag je weiterem offenen Finding
  select case when count(*) = 0 then 0
              else least(100, max(public.severity_weight(f.severity)) + 5 * (count(*) - 1)) end
    into v_score
    from public.findings f
   where f.crypto_asset_id = p_id and f.status in ('open', 'in_progress');

  update public.crypto_assets set risk_score = coalesce(v_score, 0)
   where id = p_id and risk_score is distinct from coalesce(v_score, 0);
end $$;

-- AFTER-Trigger: nach jeder Änderung an einem Krypto-Asset neu bewerten
create or replace function public.crypto_assets_after_write()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  -- Rekursion verhindern (evaluate_crypto_asset aktualisiert risk_score)
  if pg_trigger_depth() > 1 then
    return null;
  end if;
  -- Reine Score-Aktualisierungen der Engine nicht erneut auswerten
  if tg_op = 'UPDATE' and (to_jsonb(new) - 'risk_score' - 'updated_at' - 'last_seen')
                        = (to_jsonb(old) - 'risk_score' - 'updated_at' - 'last_seen') then
    return null;
  end if;
  perform public.evaluate_crypto_asset(new.id);
  return null;
end $$;

create trigger crypto_assets_after_write
  after insert or update on public.crypto_assets
  for each row execute function public.crypto_assets_after_write();

-- Nach Änderungen an einem IT-Asset (z. B. Umgebung) die zugehörigen Krypto-Assets neu bewerten
create or replace function public.assets_after_update()
returns trigger language plpgsql security definer set search_path = '' as $$
declare v_id uuid;
begin
  if new.environment is distinct from old.environment
     or new.data_classification is distinct from old.data_classification
     or new.criticality is distinct from old.criticality
     or new.kind is distinct from old.kind then
    for v_id in select id from public.crypto_assets where asset_id = new.id loop
      perform public.evaluate_crypto_asset(v_id);
    end loop;
  end if;
  return null;
end $$;

create trigger assets_after_update
  after update on public.assets
  for each row execute function public.assets_after_update();

-- Öffentliche RPC: gesamte Organisation neu bewerten (z. B. nach Regeländerung,
-- oder täglich wegen ablaufender Zertifikate)
create or replace function public.reevaluate_org(p_org uuid)
returns integer language plpgsql security definer set search_path = '' as $$
declare v_id uuid; n integer := 0;
begin
  if (select auth.uid()) is not null and not public.can_write(p_org) then
    raise exception 'Keine Berechtigung' using errcode = '42501';
  end if;
  for v_id in select id from public.crypto_assets where org_id = p_org loop
    perform public.evaluate_crypto_asset(v_id);
    n := n + 1;
  end loop;
  -- Findings deaktivierter Regeln werden von evaluate_crypto_asset automatisch geschlossen
  return n;
end $$;

-- Wartungsjob für alle Organisationen (für pg_cron gedacht)
create or replace function public.reevaluate_all_orgs()
returns void language plpgsql security definer set search_path = '' as $$
declare v_org uuid;
begin
  for v_org in select id from public.organizations loop
    perform public.reevaluate_org(v_org);
  end loop;
end $$;

