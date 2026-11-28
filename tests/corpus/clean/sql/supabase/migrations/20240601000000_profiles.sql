-- Profiles, one per auth user, readable by everyone, editable by the owner.
create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  username text unique check (char_length(username) >= 3),
  avatar_url text,
  is_public boolean not null default true,
  updated_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "Public profiles are visible to everyone"
  on public.profiles for select
  to anon, authenticated
  using (is_public = true);

create policy "Users can insert their own profile"
  on public.profiles for insert
  to authenticated
  with check ((select auth.uid()) = id);

create policy "Users can update their own profile"
  on public.profiles for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

create policy "Admins can delete profiles"
  on public.profiles for delete
  to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');

-- Create a profile row for every new user.
create function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, username)
  values (new.id, new.raw_user_meta_data ->> 'username');
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- Helper for policies on other tables; not callable through the API.
create schema if not exists private;

create function private.is_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin', false);
$$;

revoke execute on function private.is_admin() from public, anon;
grant execute on function private.is_admin() to authenticated;

-- Server-side rate counter, writable only by the service role.
create table private.rate_limits (
  key text primary key,
  hits integer not null default 0,
  window_start timestamptz not null default now()
);

grant select on public.profiles to anon, authenticated;
grant insert, update, delete on public.profiles to authenticated;

-- Staging table for the nightly import, emptied before each load.
create temp table import_profiles (id uuid, username text);
delete from import_profiles;
