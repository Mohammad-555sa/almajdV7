-- مدارس المجد الجديد الأهلية - مخطط أولي لـ Supabase
-- شغّل مرة واحدة من Supabase Dashboard > SQL Editor.
create table if not exists public.school_state (
  id integer primary key default 1 check (id = 1),
  payload jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id)
);
create table if not exists public.user_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique not null,
  display_name text not null,
  role text not null check (role in ('admin','teacher','parent','supervisor','screen')),
  created_at timestamptz not null default now()
);
create table if not exists public.school_records (
  id text primary key,
  record_type text not null check (record_type in ('student','request','pending','history','message','delay_notice','class','permission')),
  payload jsonb not null,
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id)
);
create or replace function public.current_school_role()
returns text language sql stable security definer set search_path = ''
as $$ select role from public.user_profiles where id = (select auth.uid()) $$;
create or replace function public.is_school_admin()
returns boolean language sql stable security definer set search_path = ''
as $$ select coalesce(public.current_school_role() = 'admin', false) $$;
alter table public.school_state enable row level security;
alter table public.user_profiles enable row level security;
alter table public.school_records enable row level security;
create policy "bootstrap first school admin" on public.user_profiles
for insert to authenticated with check (id = (select auth.uid()) and role = 'admin' and not exists (select 1 from public.user_profiles));
create policy "admins manage profiles" on public.user_profiles for all to authenticated using (public.is_school_admin()) with check (public.is_school_admin());
create policy "users read own profile" on public.user_profiles for select to authenticated using (id = (select auth.uid()));
create policy "school members read state" on public.school_state for select to authenticated using (exists (select 1 from public.user_profiles where id = (select auth.uid())));
create policy "admins manage state" on public.school_state for all to authenticated using (public.is_school_admin()) with check (public.is_school_admin());
create policy "school members read records" on public.school_records for select to authenticated using (exists (select 1 from public.user_profiles where id = (select auth.uid())));
create policy "admins manage all records" on public.school_records for all to authenticated using (public.is_school_admin()) with check (public.is_school_admin());
create policy "school staff update operational records" on public.school_records for all to authenticated using (public.current_school_role() in ('teacher','screen','supervisor') and record_type in ('request','pending','message','delay_notice')) with check (public.current_school_role() in ('teacher','screen','supervisor') and record_type in ('request','pending','message','delay_notice'));
create policy "parents update own operational records" on public.school_records for all to authenticated using (public.current_school_role() = 'parent' and record_type in ('request','pending','message','delay_notice') and (payload->>'parent' = (select auth.uid())::text or payload->>'owner_id' = (select auth.uid())::text)) with check (public.current_school_role() = 'parent' and record_type in ('request','pending','message','delay_notice') and (payload->>'parent' = (select auth.uid())::text or payload->>'owner_id' = (select auth.uid())::text));
grant select, insert, update, delete on public.user_profiles, public.school_state, public.school_records to authenticated;
