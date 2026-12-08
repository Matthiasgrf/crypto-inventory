-- Rescans aktualisieren bestehende Einträge per Upsert auf (org_id, dedup_key);
-- dafür muss dedup_key im UPDATE-Teil gesetzt werden dürfen.
grant update (dedup_key) on public.crypto_assets to authenticated;
