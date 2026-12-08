-- Monochrome user-management schema for Supabase / PostgreSQL.
-- Apply only after creating a Supabase project and enabling Supabase Auth.
-- Do not store media files, filenames, private messages, passwords, or device hardware IDs here.

create extension if not exists pgcrypto;

create table if not exists public.admin_users (
    user_id uuid primary key references auth.users(id) on delete cascade,
    role text not null default 'admin' check (role in ('admin', 'moderator', 'support')),
    created_at timestamptz not null default now()
);

create table if not exists public.profiles (
    id uuid primary key references auth.users(id) on delete cascade,
    display_name text,
    status text not null default 'active' check (status in ('active', 'warned', 'banned')),
    ban_reason text,
    banned_at timestamptz,
    app_version_code integer,
    installation_hash text,
    created_at timestamptz not null default now(),
    last_seen_at timestamptz
);

create unique index if not exists profiles_installation_hash_idx
    on public.profiles (installation_hash)
    where installation_hash is not null;

create table if not exists public.activity_events (
    id uuid primary key default gen_random_uuid(),
    user_id uuid not null references public.profiles(id) on delete cascade,
    event_type text not null check (event_type in (
        'app_open', 'app_update_seen', 'announcement_seen',
        'media_import_completed', 'media_delete_completed', 'support_request'
    )),
    app_version_code integer,
    created_at timestamptz not null default now(),
    -- Allowlisted, non-sensitive counts/flags only. Never put file names or media content here.
    metadata jsonb not null default '{}'::jsonb,
    check (
        jsonb_typeof(metadata) = 'object'
        and (metadata - 'added_count' - 'deleted_count' - 'elapsed_ms') = '{}'::jsonb
        and (not (metadata ? 'added_count') or jsonb_typeof(metadata->'added_count') = 'number')
        and (not (metadata ? 'deleted_count') or jsonb_typeof(metadata->'deleted_count') = 'number')
        and (not (metadata ? 'elapsed_ms') or jsonb_typeof(metadata->'elapsed_ms') = 'number')
    )
);

create index if not exists activity_events_user_time_idx
    on public.activity_events (user_id, created_at desc);

create table if not exists public.announcements (
    id uuid primary key default gen_random_uuid(),
    kind text not null check (kind in ('welcome', 'announcement', 'warning', 'maintenance')),
    title text not null,
    body text not null,
    enabled boolean not null default true,
    starts_at timestamptz,
    ends_at timestamptz,
    created_by uuid references auth.users(id),
    created_at timestamptz not null default now()
);

create table if not exists public.app_settings (
    setting_key text primary key,
    value jsonb not null,
    is_public boolean not null default true,
    updated_by uuid references auth.users(id),
    updated_at timestamptz not null default now()
);

create table if not exists public.admin_audit_log (
    id uuid primary key default gen_random_uuid(),
    actor_id uuid references auth.users(id),
    action text not null,
    target_user_id uuid references public.profiles(id),
    reason text,
    details jsonb not null default '{}'::jsonb,
    created_at timestamptz not null default now()
);

-- Create a minimal profile automatically after a Supabase Auth registration.
create or replace function public.handle_new_monochrome_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
    insert into public.profiles(id, display_name)
    values (new.id, new.raw_user_meta_data ->> 'display_name')
    on conflict (id) do nothing;
    return new;
end;
$$;

drop trigger if exists on_auth_user_created_monochrome on auth.users;
create trigger on_auth_user_created_monochrome
after insert on auth.users
for each row execute procedure public.handle_new_monochrome_user();

create or replace function public.is_monochrome_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
    select exists (
        select 1 from public.admin_users a
        where a.user_id = auth.uid()
          and a.role in ('admin', 'moderator', 'support')
    );
$$;

alter table public.admin_users enable row level security;
alter table public.profiles enable row level security;
alter table public.activity_events enable row level security;
alter table public.announcements enable row level security;
alter table public.app_settings enable row level security;
alter table public.admin_audit_log enable row level security;

-- A user may see their own profile. Only administrators may list all profiles.
create policy profiles_read_own_or_admin on public.profiles
for select to authenticated
using (id = auth.uid() or public.is_monochrome_admin());

-- Users can update only their display name; privileged status fields are changed by RPC below.
revoke update on public.profiles from authenticated;
grant update (display_name) on public.profiles to authenticated;
create policy profiles_update_own_display_name on public.profiles
for update to authenticated
using (id = auth.uid())
with check (id = auth.uid());

create policy admin_users_read_admin_only on public.admin_users
for select to authenticated
using (public.is_monochrome_admin());

-- The client can submit a small allowlisted event for its own signed-in user only.
create policy activity_insert_own on public.activity_events
for insert to authenticated
with check (
    user_id = auth.uid()
    and exists (
        select 1 from public.profiles p
        where p.id = auth.uid() and p.status <> 'banned'
    )
);
create policy activity_read_admin_only on public.activity_events
for select to authenticated
using (public.is_monochrome_admin());

create policy announcements_read_active on public.announcements
for select to anon, authenticated
using (
    enabled = true
    and (starts_at is null or starts_at <= now())
    and (ends_at is null or ends_at >= now())
);
create policy announcements_admin_manage on public.announcements
for all to authenticated
using (public.is_monochrome_admin())
with check (public.is_monochrome_admin());

create policy public_settings_read on public.app_settings
for select to anon, authenticated
using (is_public = true or public.is_monochrome_admin());
create policy settings_admin_manage on public.app_settings
for all to authenticated
using (public.is_monochrome_admin())
with check (public.is_monochrome_admin());

create policy audit_read_admin_only on public.admin_audit_log
for select to authenticated
using (public.is_monochrome_admin());
create policy audit_insert_admin_only on public.admin_audit_log
for insert to authenticated
with check (public.is_monochrome_admin() and actor_id = auth.uid());

-- Keep last_seen updates limited to the current user's own profile.
create or replace function public.touch_my_last_seen(p_app_version_code integer)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
    update public.profiles
       set last_seen_at = now(),
           app_version_code = p_app_version_code
     where id = auth.uid() and status <> 'banned';
end;
$$;

-- Only an admin/moderator can ban or restore a user. Every action is audited.
create or replace function public.admin_set_user_status(
    p_target_user_id uuid,
    p_status text,
    p_reason text default null
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
    if not public.is_monochrome_admin() then
        raise exception 'not authorized';
    end if;
    if p_status not in ('active', 'warned', 'banned') then
        raise exception 'invalid status';
    end if;
    update public.profiles
       set status = p_status,
           ban_reason = case when p_status = 'banned' then p_reason else null end,
           banned_at = case when p_status = 'banned' then now() else null end
     where id = p_target_user_id;
    if not found then
        raise exception 'user not found';
    end if;
    insert into public.admin_audit_log(actor_id, action, target_user_id, reason)
    values (auth.uid(), 'set_user_status:' || p_status, p_target_user_id, p_reason);
end;
$$;

revoke all on function public.admin_set_user_status(uuid, text, text) from public;
grant execute on function public.admin_set_user_status(uuid, text, text) to authenticated;
revoke all on function public.touch_my_last_seen(integer) from public;
grant execute on function public.touch_my_last_seen(integer) to authenticated;

-- IMPORTANT: bootstrap the first administrator manually in the Supabase SQL editor:
-- insert into public.admin_users(user_id, role) values ('AUTH_USER_UUID_HERE', 'admin');
