-- =====================================================================
-- CryptoInventory – Kernschema
-- Mandantenfähiges Inventar kryptografischer Assets (CBOM) mit
-- rollenbasierter Zugriffskontrolle über Row Level Security.
-- =====================================================================


-- ---------------------------------------------------------------------
-- Enums
-- ---------------------------------------------------------------------
create type public.app_role as enum ('owner', 'admin', 'analyst', 'viewer');

create type public.crypto_asset_type as enum (
  'algorithm', 'certificate', 'key', 'secret', 'protocol', 'library'
);

create type public.asset_kind as enum (
  'application', 'host', 'endpoint', 'repository', 'database', 'hsm',
  'kms', 'container', 'network_device', 'cloud_service', 'other'
);

create type public.environment as enum ('production', 'staging', 'test', 'development');

create type public.severity as enum ('info', 'low', 'medium', 'high', 'critical');

create type public.finding_status as enum (
  'open', 'in_progress', 'accepted_risk', 'resolved', 'false_positive'
);

create type public.quantum_status as enum (
  'quantum_safe', 'hybrid', 'quantum_vulnerable', 'not_applicable', 'unknown'
);

create type public.scan_type as enum (
  'cbom_import', 'tls_scan', 'code_scan', 'filesystem_scan', 'certificate_import',
  'csv_import', 'manual', 'demo'
);

-- ---------------------------------------------------------------------
-- Organisationen & Mitglieder
-- ---------------------------------------------------------------------
create table public.organizations (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 2 and 120),
  created_by  uuid references auth.users (id) on delete set null,
  created_at  timestamptz not null default now()
);

create table public.profiles (
  id          uuid primary key references auth.users (id) on delete cascade,
  email       text,
  full_name   text,
  created_at  timestamptz not null default now()
);

create table public.org_members (
  org_id      uuid not null references public.organizations (id) on delete cascade,
  user_id     uuid not null references auth.users (id) on delete cascade,
  role        public.app_role not null default 'viewer',
  created_at  timestamptz not null default now(),
  primary key (org_id, user_id)
);
create index org_members_user_idx on public.org_members (user_id);

create table public.org_invitations (
  id          uuid primary key default gen_random_uuid(),
  org_id      uuid not null references public.organizations (id) on delete cascade,
  email       text not null,
  role        public.app_role not null default 'viewer' check (role <> 'owner'),
  invited_by  uuid references auth.users (id) on delete set null,
  created_at  timestamptz not null default now(),
  unique (org_id, email)
);

-- ---------------------------------------------------------------------
-- IT-Assets (Systeme, Anwendungen, Endpunkte …), in denen Krypto steckt
-- ---------------------------------------------------------------------
create table public.assets (
  id                  uuid primary key default gen_random_uuid(),
  org_id              uuid not null references public.organizations (id) on delete cascade,
  name                text not null,
  kind                public.asset_kind not null default 'application',
  environment         public.environment not null default 'production',
  owner               text,
  business_unit       text,
  criticality         public.severity not null default 'medium',
  data_classification text not null default 'internal'
                      check (data_classification in ('public', 'internal', 'confidential', 'strictly_confidential')),
  hostname            text,
  description         text,
  tags                text[] not null default '{}',
  created_at          timestamptz not null default now(),
  updated_at          timestamptz not null default now(),
  unique (org_id, name)
);
create index assets_org_idx on public.assets (org_id);

-- ---------------------------------------------------------------------
-- Scans / Importe (Discovery-Läufe)
-- ---------------------------------------------------------------------
create table public.scans (
  id           uuid primary key default gen_random_uuid(),
  org_id       uuid not null references public.organizations (id) on delete cascade,
  name         text not null,
  scan_type    public.scan_type not null,
  source       text,
  status       text not null default 'completed' check (status in ('running', 'completed', 'failed')),
  stats        jsonb not null default '{}',
  started_at   timestamptz not null default now(),
  finished_at  timestamptz,
  created_by   uuid references auth.users (id) on delete set null default auth.uid()
);
create index scans_org_idx on public.scans (org_id, started_at desc);

-- ---------------------------------------------------------------------
-- Kryptografische Assets (CBOM-Komponenten)
-- ---------------------------------------------------------------------
create table public.crypto_assets (
  id                        uuid primary key default gen_random_uuid(),
  org_id                    uuid not null references public.organizations (id) on delete cascade,
  asset_id                  uuid references public.assets (id) on delete set null,
  scan_id                   uuid references public.scans (id) on delete set null,
  asset_type                public.crypto_asset_type not null,
  name                      text not null,
  bom_ref                   text,
  -- Algorithmus-Eigenschaften
  algorithm                 text,          -- normalisierte Familie, z. B. RSA, AES, SHA-256, ML-KEM
  primitive                 text check (primitive in (
                              'signature', 'pke', 'kem', 'key-agree', 'block-cipher', 'stream-cipher',
                              'ae', 'hash', 'mac', 'kdf', 'drbg', 'xof', 'combiner', 'other', 'unknown')),
  key_size                  integer check (key_size is null or key_size > 0),
  mode                      text,
  padding                   text,
  curve                     text,
  parameter_set             text,
  oid                       text,
  crypto_functions          text[] not null default '{}',
  classical_security_level  integer,
  nist_quantum_level        integer check (nist_quantum_level is null or nist_quantum_level between 0 and 6),
  -- Protokoll
  protocol_version          text,
  cipher_suites             text[] not null default '{}',
  -- Bibliothek
  library_name              text,
  library_version           text,
  -- Zertifikat
  cert_subject              text,
  cert_issuer               text,
  cert_serial               text,
  signature_algorithm       text,
  fingerprint_sha256        text,
  not_before                timestamptz,
  not_after                 timestamptz,
  -- Schlüsselmaterial
  key_state                 text check (key_state is null or key_state in (
                              'pre-activation', 'active', 'suspended', 'deactivated', 'compromised', 'destroyed')),
  -- Fundstelle & Herkunft
  location                  text,
  source                    text not null default 'manual',
  properties                jsonb not null default '{}',
  -- Bewertung (vom System berechnet)
  quantum_status            public.quantum_status not null default 'unknown',
  risk_score                integer not null default 0 check (risk_score between 0 and 100),
  dedup_key                 text not null,
  first_seen                timestamptz not null default now(),
  last_seen                 timestamptz not null default now(),
  created_at                timestamptz not null default now(),
  updated_at                timestamptz not null default now(),
  unique (org_id, dedup_key)
);
create index crypto_assets_org_type_idx on public.crypto_assets (org_id, asset_type);
create index crypto_assets_asset_idx on public.crypto_assets (asset_id);
create index crypto_assets_scan_idx on public.crypto_assets (scan_id);
create index crypto_assets_not_after_idx on public.crypto_assets (org_id, not_after) where not_after is not null;

-- ---------------------------------------------------------------------
-- Richtlinien (Policy-Regeln) & Findings
-- ---------------------------------------------------------------------
create table public.policy_rules (
  id           uuid primary key default gen_random_uuid(),
  org_id       uuid not null references public.organizations (id) on delete cascade,
  code         text not null,
  name         text not null,
  description  text,
  category     text not null default 'compliance'
               check (category in ('deprecated', 'weak', 'quantum', 'expiry', 'compliance', 'hygiene')),
  severity     public.severity not null default 'medium',
  -- Liste von Bedingungen (UND-verknüpft): [{"field":"algorithm","op":"in","value":["MD5"]}]
  conditions   jsonb not null default '[]' check (jsonb_typeof(conditions) = 'array'),
  remediation  text,
  reference    text,
  enabled      boolean not null default true,
  is_builtin   boolean not null default false,
  created_at   timestamptz not null default now(),
  updated_at   timestamptz not null default now(),
  unique (org_id, code)
);

create table public.findings (
  id               uuid primary key default gen_random_uuid(),
  org_id           uuid not null references public.organizations (id) on delete cascade,
  crypto_asset_id  uuid not null references public.crypto_assets (id) on delete cascade,
  rule_id          uuid not null references public.policy_rules (id) on delete cascade,
  severity         public.severity not null,
  status           public.finding_status not null default 'open',
  title            text not null,
  remediation      text,
  assignee         uuid references auth.users (id) on delete set null,
  due_date         date,
  notes            text,
  first_detected   timestamptz not null default now(),
  last_detected    timestamptz not null default now(),
  resolved_at      timestamptz,
  updated_at       timestamptz not null default now(),
  unique (crypto_asset_id, rule_id)
);
create index findings_org_status_idx on public.findings (org_id, status, severity);
create index findings_rule_idx on public.findings (rule_id);
create index findings_assignee_idx on public.findings (assignee);

-- ---------------------------------------------------------------------
-- Audit-Log
-- ---------------------------------------------------------------------
create table public.audit_log (
  id          bigint generated always as identity primary key,
  org_id      uuid not null references public.organizations (id) on delete cascade,
  actor       uuid references auth.users (id) on delete set null,
  action      text not null,
  entity      text not null,
  entity_id   text,
  summary     text,
  changes     jsonb,
  created_at  timestamptz not null default now()
);
create index audit_log_org_idx on public.audit_log (org_id, created_at desc);
create index audit_log_actor_idx on public.audit_log (actor);

-- =====================================================================
-- Hilfsfunktionen für RLS
-- =====================================================================
create or replace function public.is_org_member(p_org uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.org_members m
    where m.org_id = p_org and m.user_id = (select auth.uid())
  );
$$;

create or replace function public.has_org_role(p_org uuid, p_roles public.app_role[])
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.org_members m
    where m.org_id = p_org and m.user_id = (select auth.uid()) and m.role = any (p_roles)
  );
$$;

-- Darf schreiben (Inventar pflegen, Findings bearbeiten)
create or replace function public.can_write(p_org uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$ select public.has_org_role(p_org, array['owner','admin','analyst']::public.app_role[]); $$;

-- Darf administrieren (Richtlinien, Mitglieder)
create or replace function public.can_admin(p_org uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$ select public.has_org_role(p_org, array['owner','admin']::public.app_role[]); $$;

-- =====================================================================
-- Row Level Security
-- =====================================================================
alter table public.organizations   enable row level security;
alter table public.profiles        enable row level security;
alter table public.org_members     enable row level security;
alter table public.org_invitations enable row level security;
alter table public.assets          enable row level security;
alter table public.scans           enable row level security;
alter table public.crypto_assets   enable row level security;
alter table public.policy_rules    enable row level security;
alter table public.findings        enable row level security;
alter table public.audit_log       enable row level security;

-- organizations: Anlage nur über RPC create_organization()
create policy org_select on public.organizations for select to authenticated
  using (public.is_org_member(id));
create policy org_update on public.organizations for update to authenticated
  using (public.can_admin(id)) with check (public.can_admin(id));
create policy org_delete on public.organizations for delete to authenticated
  using (public.has_org_role(id, array['owner']::public.app_role[]));

-- profiles: eigenes Profil + Profile von Kolleg:innen derselben Organisation
create policy profiles_select on public.profiles for select to authenticated
  using (
    id = (select auth.uid())
    or exists (
      select 1 from public.org_members a
      join public.org_members b on a.org_id = b.org_id
      where a.user_id = (select auth.uid()) and b.user_id = profiles.id
    )
  );
create policy profiles_update on public.profiles for update to authenticated
  using (id = (select auth.uid())) with check (id = (select auth.uid()));

-- org_members: lesen für Mitglieder, ändern/entfernen für Admins
-- (Hinzufügen läuft über RPC add_org_member())
create policy members_select on public.org_members for select to authenticated
  using (public.is_org_member(org_id));
create policy members_update on public.org_members for update to authenticated
  using (public.can_admin(org_id)) with check (public.can_admin(org_id));
create policy members_delete on public.org_members for delete to authenticated
  using (public.can_admin(org_id) or user_id = (select auth.uid()));

create policy invitations_select on public.org_invitations for select to authenticated
  using (public.can_admin(org_id));
create policy invitations_delete on public.org_invitations for delete to authenticated
  using (public.can_admin(org_id));

-- Inventar-Tabellen: lesen = Mitglied, schreiben = Analyst+, löschen = Admin+
create policy assets_select on public.assets for select to authenticated using (public.is_org_member(org_id));
create policy assets_insert on public.assets for insert to authenticated with check (public.can_write(org_id));
create policy assets_update on public.assets for update to authenticated using (public.can_write(org_id)) with check (public.can_write(org_id));
create policy assets_delete on public.assets for delete to authenticated using (public.can_admin(org_id));

create policy scans_select on public.scans for select to authenticated using (public.is_org_member(org_id));
create policy scans_insert on public.scans for insert to authenticated with check (public.can_write(org_id));
create policy scans_update on public.scans for update to authenticated using (public.can_write(org_id)) with check (public.can_write(org_id));
create policy scans_delete on public.scans for delete to authenticated using (public.can_admin(org_id));

create policy ca_select on public.crypto_assets for select to authenticated using (public.is_org_member(org_id));
create policy ca_insert on public.crypto_assets for insert to authenticated with check (public.can_write(org_id));
create policy ca_update on public.crypto_assets for update to authenticated using (public.can_write(org_id)) with check (public.can_write(org_id));
create policy ca_delete on public.crypto_assets for delete to authenticated using (public.can_admin(org_id));

create policy rules_select on public.policy_rules for select to authenticated using (public.is_org_member(org_id));
create policy rules_insert on public.policy_rules for insert to authenticated with check (public.can_admin(org_id));
create policy rules_update on public.policy_rules for update to authenticated using (public.can_admin(org_id)) with check (public.can_admin(org_id));
create policy rules_delete on public.policy_rules for delete to authenticated using (public.can_admin(org_id) and not is_builtin);

-- Findings werden ausschließlich von der Policy-Engine erzeugt; Analysten bearbeiten den Workflow
create policy findings_select on public.findings for select to authenticated using (public.is_org_member(org_id));
create policy findings_update on public.findings for update to authenticated using (public.can_write(org_id)) with check (public.can_write(org_id));

create policy audit_select on public.audit_log for select to authenticated using (public.is_org_member(org_id));

-- Anonyme Rolle bekommt keinerlei Tabellenrechte
revoke all on all tables in schema public from anon;
