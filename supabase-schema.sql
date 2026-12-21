-- ============================================================
-- AgentShield Database Schema
-- Run this in your Supabase SQL editor
-- ============================================================

-- Enable UUID extension
create extension if not exists "uuid-ossp";

-- ── Organizations ────────────────────────────────────────────
create table if not exists organizations (
  id uuid primary key default uuid_generate_v4(),
  name text not null,
  plan text not null default 'free', -- free | starter | pro | enterprise
  api_key text not null unique default ('as_' || replace(gen_random_uuid()::text, '-', '')),
  owner_email text,
  request_count integer default 0,
  blocked_count integer default 0,
  created_at timestamptz default now(),
  updated_at timestamptz default now()
);

-- ── Agents ──────────────────────────────────────────────────
create table if not exists agents (
  id uuid primary key default uuid_generate_v4(),
  org_id uuid not null references organizations(id) on delete cascade,
  name text not null,
  description text,
  status text default 'active', -- active | paused | blocked
  total_requests integer default 0,
  blocked_requests integer default 0,
  last_seen_at timestamptz,
  created_at timestamptz default now()
);

create index if not exists idx_agents_org_id on agents(org_id);
create unique index if not exists idx_agents_org_name on agents(org_id, name);

-- ── Audit Logs ───────────────────────────────────────────────
create table if not exists audit_logs (
  id uuid primary key default uuid_generate_v4(),
  org_id uuid not null references organizations(id) on delete cascade,
  agent_id uuid references agents(id) on delete set null,
  agent_name text not null,
  action_type text not null, -- api_call | llm_call | db_query | file_write | unknown
  target_url text not null,
  method text not null default 'POST',
  request_payload_preview text, -- truncated to 1000 chars
  threat_level text not null default 'safe', -- safe | suspicious | blocked
  threat_type text, -- prompt_injection | data_exfiltration | jailbreak | pii_leak | ...
  threat_reason text,
  confidence_score float default 0.0,
  blocked boolean not null default false,
  latency_ms integer,
  response_status integer,
  created_at timestamptz default now()
);

create index if not exists idx_audit_logs_org_id on audit_logs(org_id);
create index if not exists idx_audit_logs_agent_id on audit_logs(agent_id);
create index if not exists idx_audit_logs_created_at on audit_logs(created_at desc);
create index if not exists idx_audit_logs_blocked on audit_logs(blocked) where blocked = true;
create index if not exists idx_audit_logs_threat_level on audit_logs(threat_level);

-- ── Rules ────────────────────────────────────────────────────
create table if not exists rules (
  id uuid primary key default uuid_generate_v4(),
  org_id uuid not null references organizations(id) on delete cascade,
  name text not null,
  rule_type text not null, -- block_url | block_keyword | rate_limit | custom_regex
  config jsonb not null default '{}',
  action text not null default 'block', -- block | alert | log
  enabled boolean default true,
  created_at timestamptz default now()
);

create index if not exists idx_rules_org_id on rules(org_id);

-- ── Alert Configs ─────────────────────────────────────────────
create table if not exists alert_configs (
  id uuid primary key default uuid_generate_v4(),
  org_id uuid not null references organizations(id) on delete cascade,
  channel text not null, -- slack | email | webhook
  config jsonb not null default '{}', -- { webhook_url, email, etc. }
  enabled boolean default true,
  created_at timestamptz default now()
);

-- ── RLS Policies ─────────────────────────────────────────────
-- Enable Row Level Security
alter table organizations enable row level security;
alter table agents enable row level security;
alter table audit_logs enable row level security;
alter table rules enable row level security;
alter table alert_configs enable row level security;

-- Users can only see their own org's data
-- (Supabase Auth user_id stored in org metadata)
-- For now, service role key bypasses RLS (used by proxy)

-- ── Realtime ─────────────────────────────────────────────────
-- Enable realtime for audit_logs (dashboard live feed)
alter publication supabase_realtime add table audit_logs;

-- ── Helper Views ─────────────────────────────────────────────
create or replace view agent_stats as
select
  a.id,
  a.org_id,
  a.name,
  a.status,
  count(al.id) as total_requests,
  count(al.id) filter (where al.blocked = true) as blocked_requests,
  count(al.id) filter (where al.threat_level = 'suspicious') as suspicious_requests,
  max(al.created_at) as last_seen_at
from agents a
left join audit_logs al on al.agent_id = a.id
group by a.id, a.org_id, a.name, a.status;

-- ── Seed: Demo Organization ───────────────────────────────────
-- (Remove before production)
insert into organizations (name, plan, owner_email)
values ('Demo Org', 'starter', 'demo@agentshield.dev')
returning id, api_key;
