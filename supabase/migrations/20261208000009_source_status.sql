-- =====================================================================
-- Status aus der Quelle übernehmen (z. B. accepted_risk aus migrate-post-quantum)
--
-- Eine Regel mit status_field liest den Status des Befunds aus dem Datensatz.
-- Meldet die Quelle accepted_risk, wird das Finding auf „Risiko akzeptiert“
-- gesetzt. Nimmt die Quelle die Akzeptanz zurück, wird es wieder geöffnet.
-- Übernommen wird nur, wenn sich der Wert in der Quelle ändert: Ändert ein
-- Nutzer den Status im Tool, überschreibt ein erneuter Import das nicht.
-- =====================================================================

alter table public.policy_rules add column if not exists status_field text;
comment on column public.policy_rules.status_field is
  'Optionaler Pfad (z. B. properties.mpq.remediation_status): Wert accepted_risk setzt das Finding auf akzeptiert';

alter table public.findings add column if not exists source_status text;
comment on column public.findings.source_status is
  'Zuletzt gesehener Status laut Quelle (status_field der Regel); nur von der Engine geschrieben';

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
  v_src text;
  v_note constant text := 'Risikoakzeptanz aus der Quelle übernommen.';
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
      v_src         := left(lower(public.eval_field_text(v_row, r.status_field)), 50);

      insert into public.findings (org_id, crypto_asset_id, rule_id, severity, title, remediation, status, notes, source_status)
      values (v_org, p_id, r.id, v_severity, v_title, v_remediation,
              case when v_src = 'accepted_risk' then 'accepted_risk' else 'open' end::public.finding_status,
              case when v_src = 'accepted_risk' then v_note end,
              v_src)
      on conflict (crypto_asset_id, rule_id) do update
        set severity      = excluded.severity,
            title         = excluded.title,
            remediation   = excluded.remediation,
            last_detected = now(),
            status = case
              -- Quelle meldet neu „Risiko akzeptiert“ (ein „false positive“ des Nutzers bleibt)
              when excluded.source_status = 'accepted_risk' and public.findings.source_status is distinct from 'accepted_risk'
                   and public.findings.status <> 'false_positive'
                then 'accepted_risk'::public.finding_status
              -- Quelle nimmt die Akzeptanz zurück
              when public.findings.source_status = 'accepted_risk' and excluded.source_status is distinct from 'accepted_risk'
                   and public.findings.status = 'accepted_risk'
                then 'open'::public.finding_status
              -- automatisch geschlossene Findings werden wieder geöffnet
              when public.findings.status = 'resolved' then 'open'::public.finding_status
              else public.findings.status end,
            resolved_at = case when public.findings.status = 'resolved' then null else public.findings.resolved_at end,
            notes = case
              when excluded.source_status = 'accepted_risk' and public.findings.source_status is distinct from 'accepted_risk'
                   and public.findings.status <> 'false_positive' and public.findings.notes is null
                then v_note
              else public.findings.notes end,
            source_status = excluded.source_status;
    end if;
  end loop;

  -- Nicht mehr zutreffende Findings automatisch schließen; auch von der Quelle akzeptierte
  update public.findings f
     set status = 'resolved', resolved_at = now()
   where f.crypto_asset_id = p_id
     and (f.status in ('open', 'in_progress') or (f.status = 'accepted_risk' and f.source_status = 'accepted_risk'))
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

create or replace function public.seed_mpq_policies(p_org uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  insert into public.policy_rules (org_id, code, name, description, category, severity, conditions, remediation, reference,
                                   is_builtin, title_field, remediation_field, severity_field, status_field)
  values (p_org, 'MPQ-FINDING', 'Bestätigter PQC-Befund (migrate-post-quantum)',
    'Vom Agent-Skill migrate-post-quantum bestätigter, noch nicht behobener Befund. Titel, Schwere und Maßnahme stammen aus der Bewertung des Skills (Exposition, Blast Radius, Migrationsweg); „accepted_risk“ wird als Risikoakzeptanz übernommen.',
    'quantum', 'medium',
    '[{"field":"source","op":"eq","value":"migrate-post-quantum"},
      {"field":"properties.mpq.verdict","op":"eq","value":"confirmed"},
      {"field":"properties.mpq.remediation_status","op":"not_in","value":["remediated"]}]',
    'Migrationsweg laut Befund umsetzen.', 'github.com/Factory-AI/migrate-post-quantum', true,
    'properties.mpq.title', 'properties.mpq.remediation', 'properties.mpq.severity', 'properties.mpq.remediation_status')
  on conflict (org_id, code) do nothing;
end $$;

-- Bestehende MPQ-Regeln ergänzen und betroffene Krypto-Assets neu bewerten
update public.policy_rules
   set status_field = 'properties.mpq.remediation_status',
       description = 'Vom Agent-Skill migrate-post-quantum bestätigter, noch nicht behobener Befund. Titel, Schwere und Maßnahme stammen aus der Bewertung des Skills (Exposition, Blast Radius, Migrationsweg); „accepted_risk“ wird als Risikoakzeptanz übernommen.'
 where code = 'MPQ-FINDING' and is_builtin and status_field is null;

do $$
declare v_id uuid;
begin
  for v_id in select id from public.crypto_assets where source = 'migrate-post-quantum' loop
    perform public.evaluate_crypto_asset(v_id);
  end loop;
end $$;

revoke execute on function public.evaluate_crypto_asset(uuid), public.seed_mpq_policies(uuid) from public, anon, authenticated;
