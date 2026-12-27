-- ============================================================================
-- Owner2Tenant — Auto-Removal (>20 Flags), Banned Email/Phone Blocklist,
--                Mobile Number on Registration & Occupied Privacy
-- Run this snippet in Supabase Dashboard -> SQL Editor.
-- Safe to re-run (idempotent). Does not delete any existing live accounts/rows.
-- ============================================================================

-- 1. Hide any Occupied listings from public/tenants at the database RLS level
drop policy if exists "Anyone can read listings without private contacts" on public.properties;
drop policy if exists "Public reads only Available listings" on public.properties;
create policy "Public reads only Available listings"
  on public.properties for select
  using (status = 'Available' or auth.uid() = owner_id);

-- 2. Add private mobile number column to profiles & canonical helper functions
alter table public.profiles add column if not exists phone text not null default '';

create or replace function public.normalize_phone(p_phone text)
returns text
language plpgsql
immutable
as $$
declare
  v_digits text;
begin
  v_digits := regexp_replace(coalesce(p_phone, ''), '\D', '', 'g');
  if length(v_digits) = 12 and left(v_digits, 2) = '91' then
    return right(v_digits, 10);
  end if;
  if length(v_digits) = 11 and left(v_digits, 1) = '0' then
    return right(v_digits, 10);
  end if;
  return v_digits;
end;
$$;

-- Built-in PostgreSQL SHA-256 (no external extensions required)
create or replace function public.hash_identifier(p_value text)
returns text
language sql
immutable
as $$
  select encode(sha256(convert_to(coalesce(p_value, ''), 'UTF8')), 'hex');
$$;

-- Prevent duplicate active accounts using the same normalized mobile number
create unique index if not exists idx_profiles_phone_unique
  on public.profiles (public.normalize_phone(phone))
  where public.normalize_phone(phone) <> '';

-- 3. Privacy-preserving blocklist (stores ONLY SHA-256 hashes of banned emails/phones)
create table if not exists public.banned_identifiers (
  id uuid primary key default gen_random_uuid(),
  identifier_type text not null check (identifier_type in ('email', 'phone')),
  identifier_hash text not null unique,
  role text not null check (role in ('tenant', 'landlord')),
  reason text not null default 'Exceeded 20 unique flags',
  banned_at timestamptz not null default now()
);

alter table public.banned_identifiers enable row level security;
-- No direct SELECT/INSERT/UPDATE/DELETE policies for anon/authenticated.
-- Only SECURITY DEFINER functions and triggers can access this table.

-- Pre-signup check RPC so the registration form can give a clear message
create or replace function public.check_registration_allowed(p_email text, p_phone text)
returns table (allowed boolean, reason text)
language plpgsql
security definer
set search_path = public
as $$
declare
  v_email text;
  v_phone text;
begin
  v_email := lower(trim(coalesce(p_email, '')));
  v_phone := public.normalize_phone(p_phone);

  if v_email <> '' and exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'email'
      and identifier_hash = public.hash_identifier(v_email)
  ) then
    return query select false, 'This email address is permanently blocked from creating a new account.';
    return;
  end if;

  if v_phone <> '' and exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'phone'
      and identifier_hash = public.hash_identifier(v_phone)
  ) then
    return query select false, 'This mobile number is permanently blocked from creating a new account.';
    return;
  end if;

  if v_email <> '' and exists (
    select 1 from public.profiles where lower(email) = v_email
  ) then
    return query select false, 'An account with this email already exists. Please sign in instead.';
    return;
  end if;

  if v_phone <> '' and exists (
    select 1 from public.profiles where public.normalize_phone(phone) = v_phone
  ) then
    return query select false, 'An account with this mobile number already exists. Please sign in instead.';
    return;
  end if;

  return query select true, ''::text;
end;
$$;

grant execute on function public.check_registration_allowed(text, text) to anon, authenticated;

-- 4. Server-side enforcement on signup: store phone + block banned/duplicate email & phone
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_role text;
  v_name text;
  v_email text;
  v_phone text;
begin
  v_email := lower(trim(coalesce(new.email, '')));
  v_phone := public.normalize_phone(new.raw_user_meta_data ->> 'phone');

  if v_email <> '' and exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'email'
      and identifier_hash = public.hash_identifier(v_email)
  ) then
    raise exception 'This email address is permanently blocked from creating a new account.';
  end if;

  if v_phone <> '' and exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'phone'
      and identifier_hash = public.hash_identifier(v_phone)
  ) then
    raise exception 'This mobile number is permanently blocked from creating a new account.';
  end if;

  if v_phone <> '' and exists (
    select 1 from public.profiles where public.normalize_phone(phone) = v_phone
  ) then
    raise exception 'An account with this mobile number already exists.';
  end if;

  v_role := coalesce(new.raw_user_meta_data ->> 'role', 'tenant');
  if v_role not in ('tenant', 'landlord') then
    v_role := 'tenant';
  end if;

  v_name := trim(coalesce(new.raw_user_meta_data ->> 'full_name', split_part(v_email, '@', 1)));
  if char_length(v_name) < 2 then
    v_name := 'User';
  end if;

  insert into public.profiles (id, full_name, email, phone, role)
  values (new.id, v_name, v_email, v_phone, v_role)
  on conflict (id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- 5. Auto-delete & BAN a LANDLORD account once any of their properties gets > 20 unique flags
--    (hashes email + profile phone + listing contact phone(s), then cascades delete from auth.users)
create or replace function public.handle_property_flag_threshold()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count bigint;
  v_owner_id uuid;
  v_email text;
  v_profile_phone text;
  v_contact_rec record;
begin
  select count(*) into v_count
  from public.listing_flags
  where property_id = new.property_id;

  if v_count > 20 then
    select owner_id into v_owner_id
    from public.properties
    where id = new.property_id;

    if v_owner_id is not null then
      select lower(trim(email)), public.normalize_phone(phone)
      into v_email, v_profile_phone
      from public.profiles
      where id = v_owner_id;

      if coalesce(v_email, '') <> '' then
        insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
        values ('email', public.hash_identifier(v_email), 'landlord', 'Property exceeded 20 unique flags')
        on conflict (identifier_hash) do nothing;
      end if;

      if coalesce(v_profile_phone, '') <> '' then
        insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
        values ('phone', public.hash_identifier(v_profile_phone), 'landlord', 'Property exceeded 20 unique flags')
        on conflict (identifier_hash) do nothing;
      end if;

      for v_contact_rec in
        select distinct public.normalize_phone(owner_phone) as norm_phone
        from public.property_contacts
        where owner_id = v_owner_id
      loop
        if coalesce(v_contact_rec.norm_phone, '') <> '' then
          insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
          values ('phone', public.hash_identifier(v_contact_rec.norm_phone), 'landlord', 'Property exceeded 20 unique flags')
          on conflict (identifier_hash) do nothing;
        end if;
      end loop;

      delete from auth.users where id = v_owner_id;
    else
      delete from public.properties where id = new.property_id;
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_property_flag_threshold on public.listing_flags;
create trigger trg_property_flag_threshold
  after insert on public.listing_flags
  for each row execute function public.handle_property_flag_threshold();

-- 6. Tenant Flags table (landlords can red-flag suspicious/broker/spam tenants)
create table if not exists public.tenant_flags (
  id uuid primary key default gen_random_uuid(),
  tenant_id uuid not null references public.profiles (id) on delete cascade,
  reporter_id uuid not null references public.profiles (id) on delete cascade,
  reporter_email text not null,
  reason text not null check (reason in (
    'Broker / Agent posing as tenant',
    'Fake or spam inquiry',
    'Abusive or inappropriate behaviour',
    'Other'
  )),
  note text not null default '' check (char_length(note) <= 300),
  created_at timestamptz not null default now(),
  unique (tenant_id, reporter_id)
);

alter table public.tenant_flags enable row level security;

drop policy if exists "Landlords can flag tenants" on public.tenant_flags;
create policy "Landlords can flag tenants"
  on public.tenant_flags for insert
  with check (
    auth.uid() = reporter_id
    and exists (select 1 from public.profiles where id = auth.uid() and role = 'landlord')
  );

drop policy if exists "Users read only own tenant flags" on public.tenant_flags;
create policy "Users read only own tenant flags"
  on public.tenant_flags for select
  using (auth.uid() = reporter_id);

-- Anonymous aggregate tenant flag count (never exposes reporter identity)
create or replace function public.get_tenant_flag_counts()
returns table (tenant_id uuid, flag_count bigint)
language sql
security definer
set search_path = public
as $$
  select tf.tenant_id, count(*)::bigint as flag_count
  from public.tenant_flags tf
  group by tf.tenant_id;
$$;

grant execute on function public.get_tenant_flag_counts() to authenticated;

-- 7. Auto-delete & BAN a TENANT account once flagged by more than 20 unique landlords
--    (hashes email + mobile number, then cascades delete from auth.users)
create or replace function public.handle_tenant_flag_threshold()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count bigint;
  v_email text;
  v_phone text;
begin
  select count(*) into v_count
  from public.tenant_flags
  where tenant_id = new.tenant_id;

  if v_count > 20 then
    select lower(trim(email)), public.normalize_phone(phone)
    into v_email, v_phone
    from public.profiles
    where id = new.tenant_id;

    if coalesce(v_email, '') <> '' then
      insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
      values ('email', public.hash_identifier(v_email), 'tenant', 'Tenant exceeded 20 unique flags')
      on conflict (identifier_hash) do nothing;
    end if;

    if coalesce(v_phone, '') <> '' then
      insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
      values ('phone', public.hash_identifier(v_phone), 'tenant', 'Tenant exceeded 20 unique flags')
      on conflict (identifier_hash) do nothing;
    end if;

    delete from auth.users where id = new.tenant_id;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_tenant_flag_threshold on public.tenant_flags;
create trigger trg_tenant_flag_threshold
  after insert on public.tenant_flags
  for each row execute function public.handle_tenant_flag_threshold();
