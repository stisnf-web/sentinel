-- ============================================================================
-- SENTINEL SECURITY INTELLIGENCE — supabase/schema.sql
-- ----------------------------------------------------------------------------
-- Jalankan SELURUH file ini di Supabase Dashboard → SQL Editor → New query.
-- Idempotent-ish: aman dijalankan ulang pada project yang sama.
--
-- Isi: ekstensi, enum, 12 tabel, relasi, index, trigger, helper function,
-- dan Row Level Security (RLS) policies.
-- Prinsip: pengguna hanya bisa melihat/mengubah data MILIKNYA SENDIRI.
-- Admin hanya mendapat akses tambahan pada tabel profiles (bukan data pribadi
-- pengguna lain), sesuai prinsip least privilege.
-- ============================================================================

-- ============ 0. EKSTENSI ============
create extension if not exists "pgcrypto";   -- gen_random_uuid()

-- ============ 1. ENUM ============
do $$ begin
  create type public.user_role as enum ('super_admin', 'admin', 'security_analyst', 'user');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.risk_level as enum ('safe', 'low', 'medium', 'high', 'critical', 'info');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.alert_status as enum ('open', 'acknowledged', 'resolved');
exception when duplicate_object then null; end $$;

do $$ begin
  create type public.incident_status as enum ('open', 'in_progress', 'resolved');
exception when duplicate_object then null; end $$;

-- ============ 2. HELPER FUNCTIONS (SECURITY DEFINER untuk kebijakan RLS) ============
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role in ('admin', 'super_admin')
  );
$$;

create or replace function public.is_super_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'super_admin'
  );
$$;

create or replace function public.is_analyst()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role in ('security_analyst', 'admin', 'super_admin')
  );
$$;

-- Trigger updated_at otomatis
create or replace function public.set_updated_at()
returns trigger language plpgsql as $$
begin
  new.updated_at = now();
  return new;
end $$;

-- Trigger: buat profile otomatis saat user baru mendaftar (Supabase Auth)
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, full_name, role)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'full_name', split_part(new.email, '@', 1)),
    'user'::public.user_role
  )
  on conflict (id) do nothing;
  return new;
end $$;

-- ============ 3. TABEL 1: PROFILES ============
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text unique,
  full_name text,
  avatar_url text,
  role public.user_role not null default 'user',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
drop trigger if exists profiles_updated_at on public.profiles;
create trigger profiles_updated_at before update on public.profiles
  for each row execute function public.set_updated_at();

-- Trigger auth.users → profiles
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ============ 4. TABEL DATA (semua berpola sama: user_id → auth.users) ============

-- 4.1 security_scans: log semua aktivitas pemeriksaan (dipakai dashboard)
create table if not exists public.security_scans (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  scan_type text not null check (scan_type in ('message','link','file','anti_surveillance','application_audit','network','account','incident','ai')),
  target text,
  verdict public.risk_level not null default 'info',
  risk_score int check (risk_score between 0 and 100),
  details jsonb default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.2 message_analyses
create table if not exists public.message_analyses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  source_type text not null default 'other' check (source_type in ('sms','whatsapp','telegram','email','social','investment','job','money','other')),
  message_excerpt text,
  verdict public.risk_level not null default 'info',
  risk_score int check (risk_score between 0 and 100),
  findings jsonb default '[]'::jsonb,
  ai_summary text,
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.3 link_analyses
create table if not exists public.link_analyses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  url text not null,
  domain text,
  verdict public.risk_level not null default 'info',
  risk_score int check (risk_score between 0 and 100),
  findings jsonb default '[]'::jsonb,
  safe_browsing text default 'not_checked',
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.4 application_audits
create table if not exists public.application_audits (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  app_name text not null,
  developer text,
  platform text check (platform in ('android','ios','other')) default 'android',
  install_source text,
  permissions text[] default '{}',
  risk_score int check (risk_score between 0 and 100),
  verdict public.risk_level not null default 'info',
  findings jsonb default '[]'::jsonb,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.5 network_audits
create table if not exists public.network_audits (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  connection_type text,
  is_secure boolean,
  wifi_score int check (wifi_score between 0 and 100),
  findings jsonb default '[]'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.6 account_security
create table if not exists public.account_security (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  type text not null check (type in ('email','social','finance','marketplace','comms','other')),
  label text not null,
  identifier text,
  password_age text,
  two_factor_enabled boolean not null default false,
  suspicious_logins int default 0,
  last_login_review date,
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 4.7 file_analyses (HANYA metadata + hash; isi file tidak pernah disimpan)
create table if not exists public.file_analyses (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  file_name text not null,
  file_ext text,
  file_size bigint,
  mime_type text,
  sha256 char(64),
  verdict public.risk_level not null default 'info',
  risk_score int check (risk_score between 0 and 100),
  findings jsonb default '[]'::jsonb,
  vt_report jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.8 security_incidents (evidence disimpan base64 ≤ 1MB; opsional Storage)
create table if not exists public.security_incidents (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  title text not null,
  threat_type text,
  incident_date date,
  incident_time text,
  chronology text,
  evidence_name text,
  evidence_type text,
  evidence_b64 text,
  severity public.risk_level not null default 'medium',
  status public.incident_status not null default 'open',
  recommendation text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 4.9 security_alerts
create table if not exists public.security_alerts (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  category text not null default 'Suspicious Activity'
    check (category in ('Critical Alert','Suspicious Activity','Phishing Alert','Account Security Alert','Network Warning','Device Security Warning')),
  severity public.risk_level not null default 'info',
  title text not null,
  description text,
  source text,
  recommendation text,
  status public.alert_status not null default 'open',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- 4.10 ai_analysis_logs (audit penggunaan AI)
create table if not exists public.ai_analysis_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  log_type text not null default 'assistant',
  question text,
  answer_summary text,
  backend text,
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

-- 4.11 security_settings (satu baris per pengguna)
create table if not exists public.security_settings (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade unique,
  settings jsonb not null default '{"notifications": true, "ai_deep_analysis": true, "risk_threshold": "medium"}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- updated_at triggers untuk tabel yang memiliki kolom updated_at
do $$
declare t text;
begin
  foreach t in array array['security_scans','message_analyses','link_analyses','application_audits','network_audits',
                           'account_security','file_analyses','security_incidents','security_alerts','ai_analysis_logs','security_settings']
  loop
    execute format('drop trigger if exists %I_updated_at on public.%I;', t, t);
    execute format('create trigger %I_updated_at before update on public.%I for each row execute function public.set_updated_at();', t, t);
  end loop;
end $$;

-- ============ 5. INDEX ============
create index if not exists idx_scans_user_created on public.security_scans (user_id, created_at desc);
create index if not exists idx_scans_user_type on public.security_scans (user_id, scan_type);
create index if not exists idx_msg_user_created on public.message_analyses (user_id, created_at desc);
create index if not exists idx_msg_verdict on public.message_analyses (user_id, verdict);
create index if not exists idx_link_user_created on public.link_analyses (user_id, created_at desc);
create index if not exists idx_link_domain on public.link_analyses (user_id, domain);
create index if not exists idx_appaudit_user_created on public.application_audits (user_id, created_at desc);
create index if not exists idx_netaudit_user_created on public.network_audits (user_id, created_at desc);
create index if not exists idx_acct_user on public.account_security (user_id);
create index if not exists idx_file_user_created on public.file_analyses (user_id, created_at desc);
create index if not exists idx_file_sha256 on public.file_analyses (user_id, sha256);
create index if not exists idx_inc_user_created on public.security_incidents (user_id, created_at desc);
create index if not exists idx_inc_status on public.security_incidents (user_id, status);
create index if not exists idx_alert_user_created on public.security_alerts (user_id, created_at desc);
create index if not exists idx_alert_status on public.security_alerts (user_id, status);
create index if not exists idx_alert_severity on public.security_alerts (user_id, severity);
create index if not exists idx_ailog_user_created on public.ai_analysis_logs (user_id, created_at desc);

-- ============ 6. ROW LEVEL SECURITY ============
alter table public.profiles            enable row level security;
alter table public.security_scans      enable row level security;
alter table public.message_analyses    enable row level security;
alter table public.link_analyses       enable row level security;
alter table public.application_audits  enable row level security;
alter table public.network_audits      enable row level security;
alter table public.account_security    enable row level security;
alter table public.file_analyses       enable row level security;
alter table public.security_incidents  enable row level security;
alter table public.security_alerts     enable row level security;
alter table public.ai_analysis_logs    enable row level security;
alter table public.security_settings   enable row level security;

-- 6.1 PROFILES: sendiri bisa baca/update; admin bisa baca semua; role hanya boleh diubah super admin
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own" on public.profiles for select
  to authenticated using (id = auth.uid() or public.is_admin());

drop policy if exists "profiles_insert_own" on public.profiles;
create policy "profiles_insert_own" on public.profiles for insert
  to authenticated with check (id = auth.uid());

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles for update
  to authenticated using (id = auth.uid())
  with check (
    id = auth.uid()
    -- role tidak boleh dinaikkan sendiri: bila role berubah, pelakunya harus super admin
    and (role = old.role or public.is_super_admin())
  );

drop policy if exists "profiles_delete_admin" on public.profiles;
create policy "profiles_delete_admin" on public.profiles for delete
  to authenticated using (public.is_super_admin());

-- 6.2 SEMUA TABEL DATA: hanya pemilik
-- (dibuat loop agar konsisten; SELECT/INSERT/UPDATE/DELETE pakai auth.uid() = user_id)
do $$
declare t text;
begin
  foreach t in array array['security_scans','message_analyses','link_analyses','application_audits','network_audits',
                           'account_security','file_analyses','security_incidents','security_alerts','ai_analysis_logs','security_settings']
  loop
    execute format('drop policy if exists "%I_select_own" on public.%I;', t, t);
    execute format($f$create policy "%I_select_own" on public.%I for select to authenticated using (user_id = auth.uid());$f$, t, t);

    execute format('drop policy if exists "%I_insert_own" on public.%I;', t, t);
    execute format($f$create policy "%I_insert_own" on public.%I for insert to authenticated with check (user_id = auth.uid());$f$, t, t);

    execute format('drop policy if exists "%I_update_own" on public.%I;', t, t);
    execute format($f$create policy "%I_update_own" on public.%I for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());$f$, t, t);

    execute format('drop policy if exists "%I_delete_own" on public.%I;', t, t);
    execute format($f$create policy "%I_delete_own" on public.%I for delete to authenticated using (user_id = auth.uid());$f$, t, t);
  end loop;
end $$;

-- 6.3 SECURITY ANALYST: boleh MEMBACA (read-only) data insiden/alert milik
-- siapa pun untuk kebutuhan investigasi bersama. Tidak boleh mengubah.
drop policy if exists "incidents_read_analyst" on public.security_incidents;
create policy "incidents_read_analyst" on public.security_incidents for select
  to authenticated using (public.is_analyst());

drop policy if exists "alerts_read_analyst" on public.security_alerts;
create policy "alerts_read_analyst" on public.security_alerts for select
  to authenticated using (public.is_analyst());

-- ============ 7. GRANTS ============
grant usage on schema public to authenticated;
-- RLS membatasi baris; grant eksekusi function:
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_super_admin() to authenticated;
grant execute on function public.is_analyst() to authenticated;

-- ============ 8. CATATAN KEAMANAN ============
-- 1) SERVICE_ROLE_KEY JANGAN PERNAH dipakai di frontend. Hanya dipakai di
--    Supabase Edge Functions melalui env: SUPABASE_SERVICE_ROLE_KEY (bawaan).
-- 2) Kebijakan di atas memastikan: user hanya melihat data miliknya; admin
--    hanya mendapat akses tambahan pada profiles + insiden/alert (read-only).
-- 3) Untuk tabel security_settings, kolom user_id memiliki constraint UNIQUE
--    sehingga satu pengguna tepat punya satu baris pengaturan.
-- 4) Bukti insiden (evidence_b64) disimpan sebagai teks base64 ≤ 1MB. Untuk
--    skala besar, gunakan Supabase Storage dengan bucket privat + policy.
-- 5) Trigger handle_new_user membuat profile otomatis dengan role 'user'.
--    Promosi role hanya oleh SUPER ADMIN via Admin Dashboard.

-- ============ 9. APP_SETTINGS (identitas aplikasi tingkat organisasi) ============
-- Satu baris dengan id='global'. Menyimpan identitas aplikasi (logo, nama,
-- organisasi, tagline) yang disinkronkan dari Pengaturan > Identitas & Logo.
-- Semua pengguna terautentikasi boleh MEMBACA; hanya ADMIN/SUPER ADMIN yang
-- boleh MENULIS (dipaksa RLS di sini + dicek juga di frontend supabase.js).
create table if not exists public.app_settings (
  id text primary key default 'global',
  data jsonb not null default '{}'::jsonb,
  updated_by uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now()
);

alter table public.app_settings enable row level security;

drop policy if exists "app_settings_read_all" on public.app_settings;
create policy "app_settings_read_all" on public.app_settings
  for select to authenticated using (true);

drop policy if exists "app_settings_insert_admin" on public.app_settings;
create policy "app_settings_insert_admin" on public.app_settings
  for insert to authenticated with check (public.is_admin());

drop policy if exists "app_settings_update_admin" on public.app_settings;
create policy "app_settings_update_admin" on public.app_settings
  for update to authenticated using (public.is_admin()) with check (public.is_admin());

drop policy if exists "app_settings_delete_admin" on public.app_settings;
create policy "app_settings_delete_admin" on public.app_settings
  for delete to authenticated using (public.is_super_admin());
