-- =====================================================================
-- CryptoInventory – Standardrichtlinien, RPCs, Audit, Dashboard, Rechte
-- =====================================================================

-- ---------------------------------------------------------------------
-- Standard-Richtlinien (werden jeder neuen Organisation mitgegeben)
-- ---------------------------------------------------------------------
create or replace function public.seed_default_policies(p_org uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  insert into public.policy_rules (org_id, code, name, description, category, severity, conditions, remediation, reference, is_builtin)
  values
  (p_org, 'DEP-HASH-MD5', 'Gebrochene Hashfunktion (MD2/MD4/MD5)',
   'MD-Hashfunktionen sind kollisionsanfällig und dürfen nicht mehr verwendet werden.',
   'deprecated', 'critical', '[{"field":"algorithm","op":"in","value":["MD2","MD4","MD5"]}]',
   'Durch SHA-256 oder SHA3-256 ersetzen; für Passwörter Argon2id/scrypt verwenden.', 'NIST SP 800-131A Rev. 2; BSI TR-02102-1', true),

  (p_org, 'DEP-HASH-SHA1', 'Veraltete Hashfunktion SHA-1',
   'SHA-1 ist für Signaturen und Kollisionsresistenz gebrochen (SHAttered, 2017).',
   'deprecated', 'high', '[{"field":"algorithm","op":"eq","value":"SHA-1"}]',
   'Auf SHA-256/SHA-384 oder SHA3 migrieren.', 'NIST SP 800-131A Rev. 2', true),

  (p_org, 'DEP-CIPHER-BROKEN', 'Unsichere symmetrische Chiffre (DES/RC2/RC4)',
   'DES, RC2 und RC4 bieten keine ausreichende Sicherheit mehr.',
   'deprecated', 'critical', '[{"field":"algorithm","op":"in","value":["DES","RC2","RC4"]}]',
   'Durch AES-256-GCM oder ChaCha20-Poly1305 ersetzen.', 'BSI TR-02102-1; RFC 7465', true),

  (p_org, 'DEP-CIPHER-3DES', 'Auslaufende Chiffre 3DES',
   '3DES ist anfällig für Sweet32 und seit 2023 von NIST nicht mehr zugelassen.',
   'deprecated', 'high', '[{"field":"algorithm","op":"eq","value":"3DES"}]',
   'Durch AES-256-GCM ersetzen.', 'NIST SP 800-67 Rev. 2 (withdrawn 2024)', true),

  (p_org, 'DEP-CIPHER-LEGACY', 'Veraltete 64-Bit-Blockchiffre (Blowfish/IDEA/CAST)',
   '64-Bit-Blockchiffren sind anfällig für Birthday-Angriffe.',
   'deprecated', 'medium', '[{"field":"algorithm","op":"in","value":["Blowfish","IDEA","CAST5","CAST","SEED"]}]',
   'Durch AES-GCM ersetzen.', 'BSI TR-02102-1', true),

  (p_org, 'WEAK-MODE-ECB', 'Unsicherer Betriebsmodus ECB',
   'ECB verschlüsselt identische Blöcke identisch und verrät Muster im Klartext.',
   'weak', 'high', '[{"field":"mode","op":"eq","value":"ECB"}]',
   'Authentifizierte Verschlüsselung (GCM, CCM) oder mindestens CBC mit HMAC verwenden.', 'NIST SP 800-38A', true),

  (p_org, 'WEAK-PADDING-PKCS1', 'RSA mit PKCS#1 v1.5 Verschlüsselungs-Padding',
   'PKCS#1 v1.5 ist anfällig für Padding-Oracle-Angriffe (Bleichenbacher/ROBOT).',
   'weak', 'medium', '[{"field":"algorithm","op":"eq","value":"RSA"},{"field":"padding","op":"matches","value":"^PKCS1(v1[._]?5)?$"}]',
   'OAEP-Padding (RSAES-OAEP) verwenden.', 'RFC 8017', true),

  (p_org, 'WEAK-RSA-1024', 'RSA-Schlüssel kürzer als 2048 Bit',
   'RSA-Schlüssel unter 2048 Bit gelten als gebrochen bzw. nicht mehr zulässig.',
   'weak', 'high', '[{"field":"algorithm","op":"eq","value":"RSA"},{"field":"key_size","op":"lt","value":2048}]',
   'Neu mit mindestens 3072 Bit erzeugen – oder direkt auf ML-DSA/ML-KEM migrieren.', 'NIST SP 800-57 Pt. 1; BSI TR-02102-1', true),

  (p_org, 'WEAK-RSA-2048', 'RSA-2048 (112-Bit-Sicherheit, nur bis 2030)',
   'RSA-2048 bietet nur 112 Bit Sicherheit und ist laut NIST IR 8547 ab 2030 deprecated.',
   'weak', 'low', '[{"field":"algorithm","op":"eq","value":"RSA"},{"field":"key_size","op":"gte","value":2048},{"field":"key_size","op":"lt","value":3072}]',
   'Bei Erneuerung ≥3072 Bit oder PQC-Verfahren einsetzen.', 'NIST IR 8547 (Entwurf); BSI TR-02102-1', true),

  (p_org, 'WEAK-DH-SMALL', 'Diffie-Hellman/DSA-Gruppe kürzer als 2048 Bit',
   'Kleine DH-Gruppen sind anfällig (Logjam).',
   'weak', 'high', '[{"field":"algorithm","op":"in","value":["DH","DSA"]},{"field":"key_size","op":"lt","value":2048}]',
   'ECDHE (X25519) bzw. hybride Schlüsselvereinbarung X25519MLKEM768 verwenden.', 'RFC 7919; weakdh.org', true),

  (p_org, 'WEAK-EC-CURVE', 'Schwache elliptische Kurve',
   'Kurven mit weniger als 256 Bit bieten keine ausreichende Sicherheit.',
   'weak', 'high', '[{"field":"curve","op":"matches","value":"(secp|prime|P-?|sect|brainpoolP)(112|128|160|163|192|224)"}]',
   'P-256/P-384, X25519 oder PQC-Verfahren verwenden.', 'NIST SP 800-186', true),

  (p_org, 'WEAK-SYM-KEY', 'Symmetrischer Schlüssel kürzer als 128 Bit',
   'Symmetrische Schlüssel unter 128 Bit sind durch Brute-Force angreifbar.',
   'weak', 'high', '[{"field":"primitive","op":"in","value":["block-cipher","stream-cipher","ae","mac"]},{"field":"key_size","op":"lt","value":128}]',
   'Schlüssel mit mindestens 128, besser 256 Bit verwenden.', 'BSI TR-02102-1', true),

  (p_org, 'PROTO-SSL', 'SSL 2.0/3.0 aktiviert',
   'SSL-Protokolle sind vollständig gebrochen (DROWN, POODLE).',
   'deprecated', 'critical', '[{"field":"asset_type","op":"eq","value":"protocol"},{"field":"protocol_version","op":"matches","value":"^SSL ?v?[23]"}]',
   'SSL deaktivieren, ausschließlich TLS 1.2/1.3 anbieten.', 'RFC 6176; RFC 7568', true),

  (p_org, 'PROTO-TLS-OLD', 'Veraltetes TLS 1.0/1.1 aktiviert',
   'TLS 1.0 und 1.1 sind seit RFC 8996 offiziell abgekündigt.',
   'deprecated', 'high', '[{"field":"asset_type","op":"eq","value":"protocol"},{"field":"protocol_version","op":"matches","value":"^TLS ?v?1(\\.[01])?$"}]',
   'TLS 1.0/1.1 deaktivieren; TLS 1.3 bevorzugen.', 'RFC 8996; BSI TR-02102-2', true),

  (p_org, 'PROTO-WEAK-SUITE', 'Unsichere Cipher-Suite angeboten',
   'Cipher-Suites mit NULL, EXPORT, anonymer Aushandlung, RC4, DES oder MD5 sind unsicher.',
   'weak', 'high', '[{"field":"cipher_suites","op":"matches","value":"(NULL|EXPORT|_anon_|ADH|RC4|_DES_|DES_CBC|3DES|_MD5)"}]',
   'Cipher-Suite-Liste auf AEAD-Suites mit ECDHE beschränken.', 'BSI TR-02102-2; Mozilla Server Side TLS', true),

  (p_org, 'PROTO-NO-PFS', 'Cipher-Suite ohne Forward Secrecy',
   'Statischer RSA-Schlüsseltausch erlaubt nachträgliche Entschlüsselung bei Schlüsselkompromittierung.',
   'weak', 'medium', '[{"field":"cipher_suites","op":"matches","value":"^TLS_RSA_WITH_"}]',
   'Nur (EC)DHE-Suites zulassen.', 'BSI TR-02102-2', true),

  (p_org, 'PROTO-SSH-WEAK', 'Schwache SSH-Algorithmen',
   'ssh-dss, diffie-hellman-group1, arcfour oder hmac-md5 sind unsicher.',
   'weak', 'high', '[{"field":"cipher_suites","op":"matches","value":"(ssh-dss|diffie-hellman-group1-|diffie-hellman-group-exchange-sha1|arcfour|hmac-md5|3des-cbc)"}]',
   'Moderne Algorithmen (curve25519-sha256, sntrup761x25519-sha512, mlkem768x25519-sha256, ssh-ed25519, aes256-gcm) konfigurieren.', 'BSI TR-02102-4', true),

  (p_org, 'CERT-EXPIRED', 'Zertifikat abgelaufen',
   'Das Zertifikat ist abgelaufen.',
   'expiry', 'critical', '[{"field":"asset_type","op":"eq","value":"certificate"},{"field":"days_to_expiry","op":"lt","value":0}]',
   'Zertifikat sofort erneuern und ausrollen; automatisierte Erneuerung (ACME) prüfen.', null, true),

  (p_org, 'CERT-EXPIRING-30', 'Zertifikat läuft in < 30 Tagen ab',
   'Das Zertifikat läuft in weniger als 30 Tagen ab.',
   'expiry', 'high', '[{"field":"asset_type","op":"eq","value":"certificate"},{"field":"days_to_expiry","op":"gte","value":0},{"field":"days_to_expiry","op":"lt","value":30}]',
   'Erneuerung einplanen.', null, true),

  (p_org, 'CERT-EXPIRING-90', 'Zertifikat läuft in < 90 Tagen ab',
   'Das Zertifikat läuft in weniger als 90 Tagen ab.',
   'expiry', 'medium', '[{"field":"asset_type","op":"eq","value":"certificate"},{"field":"days_to_expiry","op":"gte","value":30},{"field":"days_to_expiry","op":"lt","value":90}]',
   'Erneuerung vorbereiten.', null, true),

  (p_org, 'CERT-WEAK-SIG', 'Zertifikat mit schwachem Signaturalgorithmus',
   'Signaturen mit SHA-1 oder MD5 sind fälschbar.',
   'weak', 'high', '[{"field":"asset_type","op":"eq","value":"certificate"},{"field":"signature_algorithm","op":"matches","value":"(sha-?1|md5|md2)"}]',
   'Zertifikat mit SHA-256 (oder höher) neu ausstellen lassen.', 'CA/B Forum Baseline Requirements', true),

  (p_org, 'CERT-LONG-VALIDITY', 'Zertifikatslaufzeit > 398 Tage',
   'Lange Laufzeiten erschweren Krypto-Agilität und widersprechen den CA/B-Forum-Vorgaben.',
   'compliance', 'low', '[{"field":"asset_type","op":"eq","value":"certificate"},{"field":"validity_days","op":"gt","value":398},{"field":"properties.is_ca","op":"not_in","value":["true"]}]',
   'Kürzere Laufzeiten und automatisierte Erneuerung einführen.', 'CA/B Forum BR 6.3.2', true),

  (p_org, 'CERT-SELF-SIGNED-PROD', 'Selbstsigniertes Zertifikat in Produktion',
   'Selbstsignierte Zertifikate in Produktionssystemen umgehen die PKI-Vertrauenskette.',
   'hygiene', 'medium', '[{"field":"asset_type","op":"eq","value":"certificate"},{"field":"properties.self_signed","op":"eq","value":"true"},{"field":"properties.is_ca","op":"not_in","value":["true"]},{"field":"asset_environment","op":"eq","value":"production"}]',
   'Zertifikat über die Unternehmens-PKI ausstellen.', null, true),

  (p_org, 'KEY-COMPROMISED', 'Kompromittierter Schlüssel im Einsatz',
   'Der Schlüssel ist als kompromittiert markiert.',
   'hygiene', 'critical', '[{"field":"key_state","op":"eq","value":"compromised"}]',
   'Schlüssel sofort widerrufen, ersetzen und betroffene Daten/Sitzungen bewerten.', 'NIST SP 800-57 Pt. 1', true),

  (p_org, 'KEY-ROTATION', 'Schlüsselrotation überfällig (> 365 Tage)',
   'Der Schlüssel ist seit mehr als einem Jahr aktiv.',
   'hygiene', 'medium', '[{"field":"asset_type","op":"in","value":["key","secret"]},{"field":"key_age_days","op":"gt","value":365},{"field":"key_state","op":"not_in","value":["destroyed","deactivated"]}]',
   'Schlüssel gemäß Kryptoperiode rotieren.', 'NIST SP 800-57 Pt. 1 §5.3', true),

  (p_org, 'HYG-HARDCODED', 'Hartcodierter Schlüssel / Secret im Code',
   'Privater Schlüssel oder Secret wurde im Quellcode bzw. Dateisystem gefunden.',
   'hygiene', 'critical', '[{"field":"properties.hardcoded","op":"eq","value":"true"}]',
   'Secret entfernen, rotieren und in einen Secrets-Manager/HSM/KMS überführen; Git-Historie bereinigen.', 'OWASP ASVS V6.4', true),

  (p_org, 'LIB-OPENSSL-EOL', 'Nicht mehr unterstützte OpenSSL-Version',
   'OpenSSL < 3.0 erhält keine Sicherheitsupdates mehr.',
   'compliance', 'high', '[{"field":"library_name","op":"matches","value":"openssl"},{"field":"library_version","op":"matches","value":"^(0\\.|1\\.)"}]',
   'Auf eine unterstützte OpenSSL-3.x-Version (LTS) aktualisieren.', 'openssl.org/policies/releasestrat', true),

  (p_org, 'PQC-HNDL', 'Harvest-now-decrypt-later-Risiko',
   'Quantenanfällige Schlüsselvereinbarung/Verschlüsselung schützt vertrauliche Daten – heute mitgeschnittener Verkehr kann später entschlüsselt werden.',
   'quantum', 'high', '[{"field":"quantum_status","op":"eq","value":"quantum_vulnerable"},{"field":"data_classification","op":"in","value":["confidential","strictly_confidential"]},{"field":"asset_type","op":"in","value":["protocol","key","algorithm"]},{"field":"primitive","op":"not_in","value":["signature"]}]',
   'Priorisiert auf hybride Schlüsselvereinbarung (X25519MLKEM768) bzw. ML-KEM migrieren.', 'NIST IR 8547; BSI „Quantum-safe cryptography“; CNSA 2.0', true),

  (p_org, 'PQC-VULNERABLE', 'Quantenanfälliges Verfahren',
   'Das Verfahren (RSA, ECC, DH, DSA) wird durch einen kryptografisch relevanten Quantencomputer gebrochen.',
   'quantum', 'medium', '[{"field":"quantum_status","op":"eq","value":"quantum_vulnerable"}]',
   'In die PQC-Migrationsplanung aufnehmen: KEM → ML-KEM (FIPS 203), Signaturen → ML-DSA (FIPS 204) / SLH-DSA (FIPS 205).', 'NIST IR 8547; FIPS 203/204/205', true),

  (p_org, 'CNSA2-AES', 'AES mit weniger als 256 Bit (CNSA 2.0)',
   'CNSA 2.0 fordert AES-256 für National-Security-Systeme.',
   'compliance', 'info', '[{"field":"algorithm","op":"eq","value":"AES"},{"field":"key_size","op":"lt","value":256}]',
   'Für langfristig schützenswerte Daten AES-256 verwenden.', 'NSA CNSA 2.0', true)
  on conflict (org_id, code) do nothing;
end $$;

-- ---------------------------------------------------------------------
-- RPCs: Organisation anlegen, Mitglieder verwalten
-- ---------------------------------------------------------------------
create or replace function public.create_organization(p_name text)
returns uuid language plpgsql security definer set search_path = '' as $$
declare v_org uuid; v_uid uuid := (select auth.uid());
begin
  if v_uid is null then
    raise exception 'Nicht angemeldet' using errcode = '42501';
  end if;
  insert into public.organizations (name, created_by) values (btrim(p_name), v_uid) returning id into v_org;
  insert into public.org_members (org_id, user_id, role) values (v_org, v_uid, 'owner');
  perform public.seed_default_policies(v_org);
  return v_org;
end $$;

create or replace function public.add_org_member(p_org uuid, p_email text, p_role public.app_role)
returns text language plpgsql security definer set search_path = '' as $$
declare v_user uuid;
begin
  if not public.can_admin(p_org) then
    raise exception 'Keine Berechtigung' using errcode = '42501';
  end if;
  if p_role = 'owner' and not public.has_org_role(p_org, array['owner']::public.app_role[]) then
    raise exception 'Nur Owner können weitere Owner ernennen' using errcode = '42501';
  end if;

  select id into v_user from auth.users where lower(email) = lower(btrim(p_email));
  if v_user is not null then
    insert into public.org_members (org_id, user_id, role) values (p_org, v_user, p_role)
    on conflict (org_id, user_id) do update set role = excluded.role;
    return 'added';
  end if;

  insert into public.org_invitations (org_id, email, role, invited_by)
  values (p_org, lower(btrim(p_email)), case when p_role = 'owner' then 'admin' else p_role end, (select auth.uid()))
  on conflict (org_id, email) do update set role = excluded.role;
  return 'invited';
end $$;

-- Mitgliederliste inkl. E-Mail (für die Einstellungsseite)
create or replace function public.list_org_members(p_org uuid)
returns table (user_id uuid, email text, full_name text, role public.app_role, created_at timestamptz)
language sql stable security definer set search_path = '' as $$
  select m.user_id, p.email, p.full_name, m.role, m.created_at
  from public.org_members m
  left join public.profiles p on p.id = m.user_id
  where m.org_id = p_org and public.is_org_member(p_org)
  order by m.created_at;
$$;

-- Mindestens ein Owner muss erhalten bleiben; Admins dürfen keine Owner ändern
create or replace function public.protect_owners()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if (select auth.uid()) is null then
    return coalesce(new, old);
  end if;
  if old.role = 'owner' and not public.has_org_role(old.org_id, array['owner']::public.app_role[]) then
    raise exception 'Nur Owner können Owner ändern oder entfernen' using errcode = '42501';
  end if;
  if tg_op = 'UPDATE' and new.role = 'owner' and old.role <> 'owner'
     and not public.has_org_role(old.org_id, array['owner']::public.app_role[]) then
    raise exception 'Nur Owner können weitere Owner ernennen' using errcode = '42501';
  end if;
  if old.role = 'owner' and (tg_op = 'DELETE' or new.role <> 'owner') then
    if (select count(*) from public.org_members where org_id = old.org_id and role = 'owner') <= 1 then
      raise exception 'Die Organisation benötigt mindestens einen Owner';
    end if;
  end if;
  return coalesce(new, old);
end $$;

create trigger org_members_protect_owners
  before update or delete on public.org_members
  for each row execute function public.protect_owners();

-- ---------------------------------------------------------------------
-- Audit-Trigger
-- ---------------------------------------------------------------------
create or replace function public.audit_trigger()
returns trigger language plpgsql security definer set search_path = '' as $$
declare
  v_old jsonb := case when tg_op <> 'INSERT' then to_jsonb(old) end;
  v_new jsonb := case when tg_op <> 'DELETE' then to_jsonb(new) end;
  v_changes jsonb;
  v_org uuid;
  v_id text;
  v_summary text;
begin
  -- Systemgesteuerte Folgeänderungen (Policy-Engine) nicht protokollieren
  if pg_trigger_depth() > 1 then
    return null;
  end if;
  -- Mitgelieferte Standardregeln bei Anlage einer Organisation nicht einzeln protokollieren
  if tg_table_name = 'policy_rules' and tg_op = 'INSERT' and (v_new ->> 'is_builtin')::boolean then
    return null;
  end if;

  v_org := coalesce(v_new ->> 'org_id', v_old ->> 'org_id')::uuid;
  v_id := coalesce(v_new ->> 'id', v_old ->> 'id', v_new ->> 'user_id', v_old ->> 'user_id');
  v_summary := coalesce(v_new ->> 'name', v_old ->> 'name', v_new ->> 'title', v_old ->> 'title', v_new ->> 'code', v_new ->> 'role', v_old ->> 'role');

  if tg_op = 'UPDATE' then
    select jsonb_object_agg(n.key, jsonb_build_object('from', v_old -> n.key, 'to', n.value))
      into v_changes
      from jsonb_each(v_new) n
     where n.key not in ('updated_at', 'last_seen', 'risk_score', 'quantum_status', 'last_detected')
       and (v_old -> n.key) is distinct from n.value;
    if v_changes is null then
      return null;
    end if;
  end if;

  insert into public.audit_log (org_id, actor, action, entity, entity_id, summary, changes)
  values (v_org, (select auth.uid()), lower(tg_op), tg_table_name, v_id, v_summary, v_changes);
  return null;
exception when foreign_key_violation then
  -- Organisation wird gerade gelöscht
  return null;
end $$;

create trigger audit_assets        after insert or update or delete on public.assets        for each row execute function public.audit_trigger();
create trigger audit_crypto_assets after insert or update or delete on public.crypto_assets for each row execute function public.audit_trigger();
create trigger audit_findings      after update                     on public.findings      for each row execute function public.audit_trigger();
create trigger audit_policy_rules  after insert or update or delete on public.policy_rules  for each row execute function public.audit_trigger();
create trigger audit_org_members   after insert or update or delete on public.org_members   for each row execute function public.audit_trigger();
create trigger audit_scans         after insert                     on public.scans         for each row execute function public.audit_trigger();

-- Bei Regeländerungen die Organisation neu bewerten
create or replace function public.policy_rules_after_change()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if pg_trigger_depth() > 1 then return null; end if;
  if tg_op = 'INSERT' and new.is_builtin then return null; end if;
  if tg_op = 'UPDATE' and new.conditions is not distinct from old.conditions
     and new.enabled is not distinct from old.enabled
     and new.severity is not distinct from old.severity
     and new.name is not distinct from old.name
     and new.remediation is not distinct from old.remediation then
    return null;
  end if;
  perform public.reevaluate_org(coalesce(new.org_id, old.org_id));
  return null;
end $$;

create trigger policy_rules_reevaluate
  after insert or update on public.policy_rules
  for each row execute function public.policy_rules_after_change();

-- ---------------------------------------------------------------------
-- Dashboard-Kennzahlen (Security Invoker: RLS greift)
-- ---------------------------------------------------------------------
create or replace function public.dashboard_stats(p_org uuid)
returns jsonb language sql stable set search_path = '' as $$
  with ca as (select * from public.crypto_assets where org_id = p_org),
       f  as (select * from public.findings where org_id = p_org and status in ('open', 'in_progress'))
  select jsonb_build_object(
    'total_crypto_assets', (select count(*) from ca),
    'total_assets',        (select count(*) from public.assets where org_id = p_org),
    'open_findings',       (select count(*) from f),
    'avg_risk',            (select coalesce(round(avg(risk_score)), 0) from ca),
    'by_type',             (select coalesce(jsonb_object_agg(asset_type, n), '{}') from (select asset_type, count(*) n from ca group by 1) x),
    'by_quantum',          (select coalesce(jsonb_object_agg(quantum_status, n), '{}') from (select quantum_status, count(*) n from ca group by 1) x),
    'findings_by_severity',(select coalesce(jsonb_object_agg(severity, n), '{}') from (select severity, count(*) n from f group by 1) x),
    'findings_by_category',(select coalesce(jsonb_object_agg(r.category, x.n), '{}') from (select rule_id, count(*) n from f group by 1) x join public.policy_rules r on r.id = x.rule_id),
    'top_algorithms',      (select coalesce(jsonb_agg(jsonb_build_object('algorithm', algorithm, 'count', n, 'quantum_status', qs) order by n desc), '[]')
                              from (select algorithm, count(*) n, min(quantum_status::text) qs from ca where algorithm is not null group by algorithm order by count(*) desc limit 10) x),
    'cert_expiry',         (select jsonb_build_object(
                              'expired', count(*) filter (where not_after < now()),
                              'd30',     count(*) filter (where not_after >= now() and not_after < now() + interval '30 days'),
                              'd90',     count(*) filter (where not_after >= now() + interval '30 days' and not_after < now() + interval '90 days'),
                              'd365',    count(*) filter (where not_after >= now() + interval '90 days' and not_after < now() + interval '365 days'),
                              'later',   count(*) filter (where not_after >= now() + interval '365 days'))
                              from ca where asset_type = 'certificate'),
    'protocols',           (select coalesce(jsonb_object_agg(protocol_version, n), '{}') from (select protocol_version, count(*) n from ca where asset_type = 'protocol' and protocol_version is not null group by 1) x),
    'riskiest_assets',     (select coalesce(jsonb_agg(x order by x.max_risk desc, x.findings desc), '[]') from (
                              select a.id, a.name, a.kind, a.environment, max(ca.risk_score) max_risk, count(distinct ca.id) crypto_count,
                                     (select count(*) from f where f.crypto_asset_id in (select id from ca c2 where c2.asset_id = a.id)) findings
                                from public.assets a join ca on ca.asset_id = a.id
                               where a.org_id = p_org
                               group by a.id order by max(ca.risk_score) desc limit 8) x)
  );
$$;

-- ---------------------------------------------------------------------
-- Rechte der API-Rollen auf Funktionen
-- ---------------------------------------------------------------------
revoke execute on all functions in schema public from public, anon;
grant execute on function
  public.is_org_member(uuid), public.has_org_role(uuid, public.app_role[]), public.can_write(uuid), public.can_admin(uuid),
  public.create_organization(text), public.add_org_member(uuid, text, public.app_role), public.list_org_members(uuid),
  public.reevaluate_org(uuid), public.dashboard_stats(uuid), public.normalize_algorithm(text),
  public.classify_quantum(public.crypto_asset_type, text, integer, text, text[], jsonb), public.rule_matches(jsonb, jsonb),
  public.severity_weight(public.severity)
to authenticated;
revoke execute on function
  public.evaluate_crypto_asset(uuid), public.crypto_asset_eval_row(uuid), public.seed_default_policies(uuid),
  public.reevaluate_all_orgs(), public.handle_new_user()
from authenticated;

-- Findings: Analysten dürfen nur Workflow-Felder ändern
revoke update on public.findings from authenticated;
grant update (status, assignee, due_date, notes, resolved_at) on public.findings to authenticated;
-- Krypto-Assets: berechnete Felder nicht direkt schreibbar
revoke insert, update on public.crypto_assets from authenticated;
grant insert (id, org_id, asset_id, scan_id, asset_type, name, bom_ref, algorithm, primitive, key_size, mode, padding, curve,
              parameter_set, oid, crypto_functions, classical_security_level, nist_quantum_level, protocol_version, cipher_suites,
              library_name, library_version, cert_subject, cert_issuer, cert_serial, signature_algorithm, fingerprint_sha256,
              not_before, not_after, key_state, location, source, properties, dedup_key)
  on public.crypto_assets to authenticated;
grant update (org_id, asset_id, scan_id, asset_type, name, bom_ref, algorithm, primitive, key_size, mode, padding, curve,
              parameter_set, oid, crypto_functions, classical_security_level, nist_quantum_level, protocol_version, cipher_suites,
              library_name, library_version, cert_subject, cert_issuer, cert_serial, signature_algorithm, fingerprint_sha256,
              not_before, not_after, key_state, location, source, properties)
  on public.crypto_assets to authenticated;
