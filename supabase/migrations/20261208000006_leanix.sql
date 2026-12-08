-- =====================================================================
-- LeanIX-Integration: IT-Systeme (Applications, IT Components) importieren.
-- LeanIX ist führend für die Stammdaten; Krypto-Daten, Umgebung und
-- Datenklassifizierung werden im Tool gepflegt.
-- =====================================================================

-- ---------------------------------------------------------------------
-- IT-Assets: Herkunft und gemasterte Felder
-- ---------------------------------------------------------------------
alter table public.assets
  add column source          text not null default 'local' check (source in ('local', 'leanix')),
  add column external_id     text,
  add column external_type   text,
  add column external_url    text,
  add column external_data   jsonb not null default '{}',
  add column lifecycle       text,
  add column mastered_fields text[] not null default '{}',
  add column synced_at       timestamptz,
  add column archived_at     timestamptz;

create unique index assets_external_idx on public.assets (org_id, external_id) where external_id is not null;

-- Felder, die bei LeanIX-Assets nur der Abgleich setzen darf
create or replace function public.assets_protect_leanix()
returns trigger language plpgsql set search_path = '' as $$
declare
  f text;
begin
  -- Abgleich (service_role) und interne Wartung ohne angemeldeten Nutzer
  if (select auth.uid()) is null then
    return coalesce(new, old);
  end if;

  if tg_op = 'INSERT' then
    if new.source <> 'local' or new.external_id is not null or new.external_type is not null
       or new.mastered_fields <> '{}' or new.synced_at is not null or new.archived_at is not null then
      raise exception 'IT-Systeme aus LeanIX werden nur über den Abgleich angelegt' using errcode = '42501';
    end if;
    return new;
  end if;

  if tg_op = 'DELETE' then
    -- Kaskade beim Löschen der Organisation zulassen
    if old.source = 'leanix' and pg_trigger_depth() = 1 then
      raise exception 'Dieses IT-System wird in LeanIX gepflegt und kann hier nicht gelöscht werden' using errcode = '42501';
    end if;
    return old;
  end if;

  if (new.source, new.external_id, new.external_type, new.external_url, new.external_data, new.lifecycle,
      new.mastered_fields, new.synced_at, new.archived_at)
     is distinct from
     (old.source, old.external_id, old.external_type, old.external_url, old.external_data, old.lifecycle,
      old.mastered_fields, old.synced_at, old.archived_at) then
    raise exception 'Die LeanIX-Verknüpfung kann nur der Abgleich ändern' using errcode = '42501';
  end if;

  if old.source = 'leanix' then
    foreach f in array old.mastered_fields loop
      if (to_jsonb(new) -> f) is distinct from (to_jsonb(old) -> f) then
        raise exception 'Das Feld "%" wird in LeanIX gepflegt', f using errcode = '42501';
      end if;
    end loop;
  end if;
  return new;
end $$;

create trigger assets_protect_leanix
  before insert or update or delete on public.assets
  for each row execute function public.assets_protect_leanix();

-- ---------------------------------------------------------------------
-- Konfiguration je Organisation (Token liegt verschlüsselt im Vault)
-- ---------------------------------------------------------------------
create table public.integrations (
  org_id           uuid not null references public.organizations (id) on delete cascade,
  provider         text not null default 'leanix' check (provider = 'leanix'),
  base_url         text not null,
  workspace        text,
  fact_sheet_types text[] not null default '{Application,ITComponent}',
  enabled          boolean not null default true,
  token_secret_id  uuid,
  has_token        boolean generated always as (token_secret_id is not null) stored,
  last_sync_at     timestamptz,
  last_status      text,
  created_at       timestamptz not null default now(),
  updated_at       timestamptz not null default now(),
  primary key (org_id, provider)
);
create trigger integrations_touch before update on public.integrations
  for each row execute function public.touch_updated_at();

alter table public.integrations enable row level security;
create policy integrations_select on public.integrations for select to authenticated
  using ((select public.can_admin(org_id)));

-- Token im Vault mitlöschen
create or replace function public.integrations_after_delete()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if old.token_secret_id is not null then
    delete from vault.secrets where id = old.token_secret_id;
  end if;
  return null;
end $$;
create trigger integrations_after_delete after delete on public.integrations
  for each row execute function public.integrations_after_delete();

-- ---------------------------------------------------------------------
-- Protokoll der Abgleiche
-- ---------------------------------------------------------------------
create table public.sync_runs (
  id           uuid primary key default gen_random_uuid(),
  org_id       uuid not null references public.organizations (id) on delete cascade,
  provider     text not null default 'leanix',
  trigger      text not null default 'manual' check (trigger in ('manual', 'scheduled')),
  triggered_by uuid references auth.users (id) on delete set null,
  status       text not null default 'running' check (status in ('running', 'completed', 'failed')),
  started_at   timestamptz not null default now(),
  finished_at  timestamptz,
  stats        jsonb not null default '{}',
  error        text
);
create index sync_runs_org_idx on public.sync_runs (org_id, started_at desc);
create index sync_runs_user_idx on public.sync_runs (triggered_by);

alter table public.sync_runs enable row level security;
create policy sync_runs_select on public.sync_runs for select to authenticated
  using ((select public.is_org_member(org_id)));

-- ---------------------------------------------------------------------
-- Konfiguration speichern (Admins)
-- ---------------------------------------------------------------------
create or replace function public.set_leanix_config(
  p_org uuid, p_base_url text, p_token text, p_types text[], p_enabled boolean
) returns void language plpgsql security definer set search_path = '' as $$
declare
  v_url text := lower(regexp_replace(trim(coalesce(p_base_url, '')), '/+$', ''));
  v_secret uuid;
  v_token_changed boolean := nullif(trim(coalesce(p_token, '')), '') is not null;
begin
  if (select auth.uid()) is null or not public.can_admin(p_org) then
    raise exception 'Keine Berechtigung' using errcode = '42501';
  end if;
  if v_url !~ '^https://([a-z0-9-]+\.)*leanix\.net$' then
    raise exception 'Ungültige LeanIX-Adresse – erwartet z. B. https://eu-10.leanix.net' using errcode = '22023';
  end if;
  if p_types is null or cardinality(p_types) = 0 or not (p_types <@ array['Application', 'ITComponent']) then
    raise exception 'Mindestens ein Factsheet-Typ (Application, ITComponent) erforderlich' using errcode = '22023';
  end if;

  select token_secret_id into v_secret from public.integrations where org_id = p_org and provider = 'leanix';
  if v_token_changed then
    if v_secret is null then
      v_secret := vault.create_secret(trim(p_token), 'leanix_token_' || p_org, 'LeanIX API-Token');
    else
      perform vault.update_secret(v_secret, trim(p_token));
    end if;
  end if;

  insert into public.integrations (org_id, provider, base_url, fact_sheet_types, enabled, token_secret_id)
  values (p_org, 'leanix', v_url, p_types, coalesce(p_enabled, true), v_secret)
  on conflict (org_id, provider) do update
    set base_url = excluded.base_url, fact_sheet_types = excluded.fact_sheet_types,
        enabled = excluded.enabled, token_secret_id = excluded.token_secret_id;

  insert into public.audit_log (org_id, actor, action, entity, entity_id, summary, changes)
  values (p_org, (select auth.uid()), 'update', 'integrations', 'leanix', 'LeanIX-Konfiguration',
          jsonb_build_object('base_url', v_url, 'fact_sheet_types', p_types, 'enabled', coalesce(p_enabled, true),
                             'token_changed', v_token_changed));
end $$;

-- Konfiguration inkl. Token – nur für die Edge Function (service_role)
create or replace function public.leanix_get_config(p_org uuid)
returns jsonb language sql stable security definer set search_path = '' as $$
  select jsonb_build_object(
    'base_url', i.base_url, 'workspace', i.workspace, 'fact_sheet_types', to_jsonb(i.fact_sheet_types),
    'enabled', i.enabled,
    'token', (select s.decrypted_secret from vault.decrypted_secrets s where s.id = i.token_secret_id))
  from public.integrations i where i.org_id = p_org and i.provider = 'leanix';
$$;

-- Geheimnis für den nächtlichen Aufruf prüfen
create or replace function public.leanix_check_cron_secret(p_secret text)
returns boolean language sql stable security definer set search_path = '' as $$
  select coalesce(p_secret <> '' and p_secret = (select decrypted_secret from vault.decrypted_secrets where name = 'leanix_cron_secret'), false);
$$;

-- ---------------------------------------------------------------------
-- Abgleich anwenden (service_role). p_items: Liste gemappter Factsheets.
-- ---------------------------------------------------------------------
create or replace function public.leanix_apply(p_org uuid, p_items jsonb)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  it jsonb;
  v_id uuid;
  v_name text;
  v_type text;
  v_crit public.severity;
  v_kind public.asset_kind;
  v_tags text[];
  v_mastered text[];
  v_now timestamptz := clock_timestamp();
  n_created int := 0; n_updated int := 0; n_unchanged int := 0; n_adopted int := 0; n_renamed int := 0; n_archived int := 0;
begin
  if p_items is null or jsonb_typeof(p_items) <> 'array' then
    raise exception 'p_items muss ein JSON-Array sein' using errcode = '22023';
  end if;
  if jsonb_array_length(p_items) = 0
     and exists (select 1 from public.assets where org_id = p_org and source = 'leanix' and archived_at is null) then
    raise exception 'LeanIX lieferte keine Factsheets – Abgleich abgebrochen, nichts archiviert';
  end if;

  -- Applications zuerst, dann stabil nach ID: Namenszusätze bleiben zwischen Läufen gleich
  for it in
    select e from jsonb_array_elements(p_items) e
    order by (e ->> 'external_type') = 'Application' desc, e ->> 'external_id'
  loop
    if coalesce(it ->> 'external_id', '') = '' or coalesce(it ->> 'name', '') = '' then
      continue;
    end if;
    v_type := coalesce(it ->> 'external_type', 'Application');
    v_crit := (it ->> 'criticality')::public.severity;
    v_kind := coalesce((it ->> 'kind')::public.asset_kind, 'application');
    v_tags := coalesce(array(select jsonb_array_elements_text(it -> 'tags')), '{}');
    v_mastered := coalesce(array(select jsonb_array_elements_text(it -> 'mastered_fields')), '{}');

    select id into v_id from public.assets where org_id = p_org and external_id = it ->> 'external_id';
    if v_id is null then
      -- gleichnamiges lokales Asset übernehmen (Krypto-Daten bleiben erhalten)
      select id into v_id from public.assets
       where org_id = p_org and source = 'local' and external_id is null and lower(name) = lower(it ->> 'name')
       limit 1;
      if v_id is not null then
        n_adopted := n_adopted + 1;
      end if;
    end if;

    v_name := left(it ->> 'name', 300);
    if exists (select 1 from public.assets where org_id = p_org and name = v_name and id is distinct from v_id) then
      v_name := v_name || ' [' || case v_type when 'ITComponent' then 'IT Component' else v_type end || ']';
      if exists (select 1 from public.assets where org_id = p_org and name = v_name and id is distinct from v_id) then
        v_name := v_name || ' ' || left(it ->> 'external_id', 8);
      end if;
      n_renamed := n_renamed + 1;
    end if;

    if v_id is null then
      insert into public.assets (org_id, name, kind, criticality, owner, business_unit, description, tags,
                                 source, external_id, external_type, external_url, external_data, lifecycle,
                                 mastered_fields, synced_at)
      values (p_org, v_name, v_kind, coalesce(v_crit, 'medium'), it ->> 'owner', it ->> 'business_unit',
              it ->> 'description', v_tags, 'leanix', it ->> 'external_id', v_type, it ->> 'external_url',
              coalesce(it -> 'external_data', '{}'), it ->> 'lifecycle', v_mastered, v_now);
      n_created := n_created + 1;
    else
      update public.assets a set
        name = v_name,
        kind = v_kind,
        criticality = case when 'criticality' = any (v_mastered) then coalesce(v_crit, a.criticality) else a.criticality end,
        owner = case when 'owner' = any (v_mastered) then it ->> 'owner' else a.owner end,
        business_unit = case when 'business_unit' = any (v_mastered) then it ->> 'business_unit' else a.business_unit end,
        description = it ->> 'description',
        tags = v_tags,
        source = 'leanix', external_id = it ->> 'external_id', external_type = v_type,
        external_url = it ->> 'external_url', external_data = coalesce(it -> 'external_data', '{}'),
        lifecycle = it ->> 'lifecycle', mastered_fields = v_mastered, archived_at = null
      where a.id = v_id
        and (a.name, a.kind, a.criticality, a.owner, a.business_unit, a.description, a.tags, a.source, a.external_id,
             a.external_type, a.external_url, a.external_data, a.lifecycle, a.mastered_fields, a.archived_at)
            is distinct from
            (v_name, v_kind,
             case when 'criticality' = any (v_mastered) then coalesce(v_crit, a.criticality) else a.criticality end,
             case when 'owner' = any (v_mastered) then it ->> 'owner' else a.owner end,
             case when 'business_unit' = any (v_mastered) then it ->> 'business_unit' else a.business_unit end,
             it ->> 'description', v_tags, 'leanix', it ->> 'external_id', v_type, it ->> 'external_url',
             coalesce(it -> 'external_data', '{}'), it ->> 'lifecycle', v_mastered, null::timestamptz);
      if found then
        n_updated := n_updated + 1;
      else
        n_unchanged := n_unchanged + 1;
      end if;
      update public.assets set synced_at = v_now where id = v_id;
    end if;
  end loop;

  -- Nicht mehr gelieferte Factsheets archivieren (nicht löschen: Krypto-Historie bleibt)
  update public.assets set archived_at = v_now
   where org_id = p_org and source = 'leanix' and archived_at is null and synced_at is distinct from v_now;
  get diagnostics n_archived = row_count;

  return jsonb_build_object('received', jsonb_array_length(p_items), 'created', n_created, 'updated', n_updated,
                            'unchanged', n_unchanged, 'adopted', n_adopted, 'renamed', n_renamed, 'archived', n_archived);
end $$;

-- ---------------------------------------------------------------------
-- Audit: reinen Zeitstempel-Abgleich nicht protokollieren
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
     where n.key not in ('updated_at', 'last_seen', 'risk_score', 'quantum_status', 'last_detected', 'synced_at')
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

-- ---------------------------------------------------------------------
-- Nächtlicher Abgleich: pg_cron ruft die Edge Function je Organisation auf.
-- Projekt-URL und Cron-Geheimnis liegen im Vault (siehe README).
-- ---------------------------------------------------------------------
do $$
begin
  if exists (select 1 from pg_available_extensions where name = 'pg_net') then
    create extension if not exists pg_net;
  end if;
  if exists (select 1 from pg_available_extensions where name = 'pg_cron') then
    create extension if not exists pg_cron;
  end if;
  if exists (select 1 from pg_namespace where nspname = 'vault')
     and not exists (select 1 from vault.secrets where name = 'leanix_cron_secret') then
    perform vault.create_secret(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''),
                                'leanix_cron_secret', 'Geheimnis für den nächtlichen LeanIX-Abgleich');
  end if;
end $$;

create or replace function public.leanix_sync_all()
returns integer language plpgsql security definer set search_path = '' as $$
declare
  v_url text := (select decrypted_secret from vault.decrypted_secrets where name = 'project_url');
  v_secret text := (select decrypted_secret from vault.decrypted_secrets where name = 'leanix_cron_secret');
  v_org uuid;
  n int := 0;
begin
  if v_url is null or v_secret is null then
    raise exception 'Vault-Einträge project_url bzw. leanix_cron_secret fehlen';
  end if;
  for v_org in select org_id from public.integrations where provider = 'leanix' and enabled and token_secret_id is not null loop
    perform net.http_post(
      url := rtrim(v_url, '/') || '/functions/v1/leanix-sync',
      headers := jsonb_build_object('Content-Type', 'application/json', 'x-cron-secret', v_secret),
      body := jsonb_build_object('org_id', v_org, 'scheduled', true),
      timeout_milliseconds := 300000);
    n := n + 1;
  end loop;
  return n;
end $$;

-- ---------------------------------------------------------------------
-- Rechte
-- ---------------------------------------------------------------------
revoke all on public.integrations, public.sync_runs from anon, authenticated;
grant select (org_id, provider, base_url, workspace, fact_sheet_types, enabled, has_token, last_sync_at, last_status,
              created_at, updated_at)
  on public.integrations to authenticated;
grant select on public.sync_runs to authenticated;
grant all on public.integrations, public.sync_runs to service_role;

revoke execute on function
  public.assets_protect_leanix(), public.integrations_after_delete(), public.set_leanix_config(uuid, text, text, text[], boolean),
  public.leanix_get_config(uuid), public.leanix_check_cron_secret(text), public.leanix_apply(uuid, jsonb),
  public.leanix_sync_all()
from public, anon, authenticated;
grant execute on function public.set_leanix_config(uuid, text, text, text[], boolean) to authenticated;
grant execute on function public.leanix_get_config(uuid), public.leanix_check_cron_secret(text), public.leanix_apply(uuid, jsonb)
  to service_role;
