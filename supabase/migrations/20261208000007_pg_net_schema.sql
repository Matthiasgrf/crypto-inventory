-- pg_net nicht im öffentlichen API-Schema betreiben (Supabase Security Advisor 0014).
-- Die Funktionen liegen unabhängig davon im Schema "net"; leanix_sync_all() ruft net.http_post auf.
do $$
begin
  if exists (select 1 from pg_extension e join pg_namespace n on n.oid = e.extnamespace
             where e.extname = 'pg_net' and n.nspname = 'public') then
    drop extension pg_net;
    create schema if not exists extensions;
    create extension pg_net with schema extensions;
  end if;
end $$;
