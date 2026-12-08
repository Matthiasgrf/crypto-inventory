-- =====================================================================
-- Explizite Tabellenrechte für die Data API.
-- Neuere Supabase-Projekte vergeben keine Default-Grants mehr an
-- anon/authenticated. Zugriff wird hier minimal freigegeben; die
-- eigentliche Mandantentrennung erzwingt Row Level Security.
-- =====================================================================

-- Gefährliche/unnötige Rechte entziehen (TRUNCATE umgeht RLS)
revoke truncate, references, trigger on all tables in schema public from anon, authenticated;
revoke all on all tables in schema public from anon;

grant select, update, delete         on public.organizations   to authenticated;
grant select, update                 on public.profiles        to authenticated;
grant select, update, delete         on public.org_members     to authenticated;
grant select, delete                 on public.org_invitations to authenticated;
grant select, insert, update, delete on public.assets          to authenticated;
grant select, insert, update, delete on public.scans           to authenticated;
grant select, insert, update, delete on public.policy_rules    to authenticated;
grant select                         on public.audit_log       to authenticated;

-- Krypto-Assets: Lesen/Löschen vollständig, Schreiben nur auf nicht berechnete Spalten
grant select, delete on public.crypto_assets to authenticated;
grant insert (id, org_id, asset_id, scan_id, asset_type, name, bom_ref, algorithm, primitive, key_size, mode, padding, curve,
              parameter_set, oid, crypto_functions, classical_security_level, nist_quantum_level, protocol_version, cipher_suites,
              library_name, library_version, cert_subject, cert_issuer, cert_serial, signature_algorithm, fingerprint_sha256,
              not_before, not_after, key_state, location, source, properties, dedup_key)
  on public.crypto_assets to authenticated;
grant update (org_id, asset_id, scan_id, asset_type, name, bom_ref, algorithm, primitive, key_size, mode, padding, curve,
              parameter_set, oid, crypto_functions, classical_security_level, nist_quantum_level, protocol_version, cipher_suites,
              library_name, library_version, cert_subject, cert_issuer, cert_serial, signature_algorithm, fingerprint_sha256,
              not_before, not_after, key_state, location, source, properties, dedup_key)
  on public.crypto_assets to authenticated;

-- Findings: nur Workflow-Felder änderbar
grant select on public.findings to authenticated;
grant update (status, assignee, due_date, notes, resolved_at) on public.findings to authenticated;

-- Service-Rolle (Server-Integrationen, Wartungsjobs)
grant all on all tables in schema public to service_role;
grant usage, select on all sequences in schema public to service_role;
grant execute on function public.reevaluate_all_orgs() to service_role;
