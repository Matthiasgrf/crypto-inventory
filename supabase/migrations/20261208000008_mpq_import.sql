-- =====================================================================
-- Import von migrate-post-quantum (findings.json)
--  * neuer Scan-Typ pqc_audit_import
--  * Regeln können Titel, Maßnahme und Schwere aus dem Datensatz lesen
--  * Standardregel MPQ-FINDING für bestätigte Befunde des Skills
-- =====================================================================

alter type public.scan_type add value if not exists 'pqc_audit_import';

alter table public.policy_rules
  add column if not exists title_field       text,
  add column if not exists remediation_field text,
  add column if not exists severity_field    text;

comment on column public.policy_rules.title_field is
  'Optionaler Pfad (z. B. properties.mpq.title): Finding-Titel aus dem Datensatz statt Regelname';
comment on column public.policy_rules.remediation_field is
  'Optionaler Pfad: Maßnahme aus dem Datensatz statt Regeltext';
comment on column public.policy_rules.severity_field is
  'Optionaler Pfad: Schwere (info|low|medium|high|critical) aus dem Datensatz statt Regelschwere';

-- Liest einen Wert über einen Punkt-Pfad aus der Auswertungssicht
create or replace function public.eval_field_text(p_row jsonb, p_path text)
returns text language sql immutable set search_path = '' as $$
  select case when p_path is null or btrim(p_path) = '' then null
              else nullif(btrim(p_row #>> string_to_array(p_path, '.')), '') end;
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
  v_title text;
  v_remediation text;
  v_sev_text text;
  v_severity public.severity;
begin
  v_row := public.crypto_asset_eval_row(p_id);
  if v_row is null then return; end if;
  v_org := (v_row ->> 'org_id')::uuid;

  for r in select * from public.policy_rules where org_id = v_org and enabled loop
    if public.rule_matches(r.conditions, v_row) then
      v_matched := v_matched || r.id;
      v_title       := left(coalesce(public.eval_field_text(v_row, r.title_field), r.name), 500);
      v_remediation := left(coalesce(public.eval_field_text(v_row, r.remediation_field), r.remediation), 4000);
      v_sev_text    := lower(public.eval_field_text(v_row, r.severity_field));
      v_severity    := case when v_sev_text in ('info', 'low', 'medium', 'high', 'critical')
                            then v_sev_text::public.severity else r.severity end;

      insert into public.findings (org_id, crypto_asset_id, rule_id, severity, title, remediation)
      values (v_org, p_id, r.id, v_severity, v_title, v_remediation)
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

-- Standardregel für migrate-post-quantum
create or replace function public.seed_mpq_policies(p_org uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  insert into public.policy_rules (org_id, code, name, description, category, severity, conditions, remediation, reference,
                                   is_builtin, title_field, remediation_field, severity_field)
  values (p_org, 'MPQ-FINDING', 'Bestätigter PQC-Befund (migrate-post-quantum)',
    'Vom Agent-Skill migrate-post-quantum bestätigter, noch nicht behobener Befund. Titel, Schwere und Maßnahme stammen aus der Bewertung des Skills (Exposition, Blast Radius, Migrationsweg).',
    'quantum', 'medium',
    '[{"field":"source","op":"eq","value":"migrate-post-quantum"},
      {"field":"properties.mpq.verdict","op":"eq","value":"confirmed"},
      {"field":"properties.mpq.remediation_status","op":"not_in","value":["remediated"]}]',
    'Migrationsweg laut Befund umsetzen.', 'github.com/Factory-AI/migrate-post-quantum', true,
    'properties.mpq.title', 'properties.mpq.remediation', 'properties.mpq.severity')
  on conflict (org_id, code) do nothing;
end $$;

-- Neue Organisationen bekommen die Regel zusammen mit den übrigen Standardregeln
alter function public.seed_default_policies(uuid) rename to seed_default_policies_core;

create or replace function public.seed_default_policies(p_org uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  perform public.seed_default_policies_core(p_org);
  perform public.seed_mpq_policies(p_org);
end $$;

-- Bestehende Organisationen
select public.seed_mpq_policies(id) from public.organizations;

revoke execute on function
  public.seed_default_policies(uuid), public.seed_default_policies_core(uuid), public.seed_mpq_policies(uuid),
  public.evaluate_crypto_asset(uuid)
from public, anon, authenticated;
grant execute on function public.eval_field_text(jsonb, text) to authenticated, service_role;
revoke execute on function public.eval_field_text(jsonb, text) from public, anon;
