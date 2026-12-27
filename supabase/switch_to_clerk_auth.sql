-- ============================================================================
-- Owner2Tenant — Clerk + Supabase Third-Party Auth Migration Schema
--
-- PREREQUISITES:
-- 1. In Clerk Dashboard: enable the Supabase integration (adds role="authenticated"
--    claim to Clerk session JWTs) and enable Email Address + Verify at sign-up.
-- 2. In Supabase Dashboard -> Authentication -> Sign In / Providers ->
--    Third-Party Auth -> Add provider -> Clerk -> paste your Clerk Domain.
--
-- WARNING:
-- Clerk user IDs are text strings (e.g., 'user_2abc...'), NOT Postgres UUIDs.
-- Running this script DROPS and recreates the Owner2Tenant public tables using
-- TEXT user IDs (auth.jwt() ->> 'sub'). Only run this once you are ready to
-- switch from Supabase Auth to Clerk Auth (existing Supabase Auth test rows
-- in these tables will be cleared; the property-photos bucket is preserved).
-- ============================================================================

-- 0. Drop old UUID-based triggers, functions & tables in dependency order
drop trigger if exists on_auth_user_created on auth.users;
drop function if exists public.handle_new_user();
drop function if exists public.get_tenant_flag_counts();
drop function if exists public.get_property_flag_counts();
drop table if exists public.tenant_flags cascade;
drop table if exists public.listing_flags cascade;
drop table if exists public.notifications cascade;
drop table if exists public.visit_requests cascade;
drop table if exists public.property_contacts cascade;
drop table if exists public.properties cascade;
drop table if exists public.profiles cascade;

-- 1. Helper Functions (pure pg_catalog, zero extensions needed)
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

create or replace function public.hash_identifier(p_value text)
returns text
language sql
immutable
as $$
  select encode(sha256(convert_to(coalesce(p_value, ''), 'UTF8')), 'hex');
$$;

-- Convenience helper returning the authenticated Clerk user ID ('user_...')
create or replace function public.clerk_user_id()
returns text
language sql
stable
as $$
  select nullif(auth.jwt() ->> 'sub', '');
$$;

-- 2. Privacy-Preserving Blocklist (SHA-256 hashes only — zero public access)
create table if not exists public.banned_identifiers (
  id uuid primary key default gen_random_uuid(),
  identifier_type text not null check (identifier_type in ('email', 'phone')),
  identifier_hash text not null unique,
  role text not null check (role in ('tenant', 'landlord')),
  reason text not null default 'Exceeded 20 unique flags',
  banned_at timestamptz not null default now()
);

alter table public.banned_identifiers enable row level security;

-- 3. User Profiles (Clerk TEXT user ID, locked single role, private mobile number)
create table public.profiles (
  id text primary key,
  full_name text not null check (char_length(trim(full_name)) >= 2),
  email text not null unique,
  phone text not null default '',
  role text not null check (role in ('tenant', 'landlord')),
  created_at timestamptz not null default now()
);

create unique index idx_profiles_phone_unique
  on public.profiles (public.normalize_phone(phone))
  where public.normalize_phone(phone) <> '';

alter table public.profiles enable row level security;

create policy "Users can read own profile"
  on public.profiles for select
  using ((select public.clerk_user_id()) = id);

create policy "Users can insert own profile once"
  on public.profiles for insert
  with check ((select public.clerk_user_id()) = id);

-- Pre-signup check RPC (called before Clerk signup for instant feedback)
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

-- Enforce blocklist, email normalization, and phone uniqueness server-side
create or replace function public.guard_profile_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  new.email := lower(trim(coalesce(new.email, '')));
  new.phone := public.normalize_phone(new.phone);

  if new.email <> '' and exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'email'
      and identifier_hash = public.hash_identifier(new.email)
  ) then
    raise exception 'This email address is permanently blocked from creating a new account.';
  end if;

  if new.phone <> '' and exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'phone'
      and identifier_hash = public.hash_identifier(new.phone)
  ) then
    raise exception 'This mobile number is permanently blocked from creating a new account.';
  end if;

  if new.phone <> '' and exists (
    select 1 from public.profiles where public.normalize_phone(phone) = new.phone
  ) then
    raise exception 'An account with this mobile number already exists.';
  end if;

  return new;
end;
$$;

create trigger trg_guard_profile_insert
  before insert on public.profiles
  for each row execute function public.guard_profile_insert();

create or replace function public.prevent_role_change()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.role <> old.role then
    raise exception 'Account role cannot be changed after registration.';
  end if;
  return new;
end;
$$;

create trigger trg_prevent_role_change
  before update on public.profiles
  for each row execute function public.prevent_role_change();

-- 4. Public Properties Table (NO phone number or email stored here)
create table public.properties (
  id uuid primary key default gen_random_uuid(),
  owner_id text not null references public.profiles (id) on delete cascade,
  owner_name text not null,
  title text not null check (char_length(trim(title)) >= 5),
  locality text not null check (char_length(trim(locality)) >= 2),
  pincode text not null check (pincode ~ '^[0-9]{6}$'),
  bhk text not null check (bhk in ('1 BHK', '2 BHK', '3 BHK')),
  area_sqft integer not null check (area_sqft >= 200 and area_sqft <= 20000),
  furnishing text not null check (furnishing in ('Fully Furnished', 'Semi-Furnished', 'Unfurnished')),
  rent integer not null check (rent >= 5000),
  deposit integer not null check (deposit >= 0),
  maintenance integer not null default 0 check (maintenance >= 0),
  available_from text not null default 'Immediate',
  photo_url text not null default '',
  description text not null check (char_length(trim(description)) >= 15),
  rule_family boolean not null default true,
  rule_working_professionals boolean not null default true,
  rule_bachelors boolean not null default false,
  rule_pets boolean not null default false,
  rule_veg_only boolean not null default false,
  feat_near_metro boolean not null default false,
  feat_newly_renovated boolean not null default false,
  feat_gated_society boolean not null default false,
  status text not null default 'Available' check (status in ('Available', 'Occupied')),
  verified_owner boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.properties enable row level security;

create policy "Public reads only Available listings"
  on public.properties for select
  using (status = 'Available' or (select public.clerk_user_id()) = owner_id);

create policy "Only owners can create own listings"
  on public.properties for insert
  with check (
    (select public.clerk_user_id()) = owner_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'landlord'
    )
  );

create policy "Owners can update own listings"
  on public.properties for update
  using ((select public.clerk_user_id()) = owner_id)
  with check ((select public.clerk_user_id()) = owner_id);

create policy "Owners can delete own listings"
  on public.properties for delete
  using ((select public.clerk_user_id()) = owner_id);

create or replace function public.protect_verified_flag()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if tg_op = 'INSERT' and coalesce(auth.role(), '') in ('authenticated', 'anon') then
    new.verified_owner := false;
  elsif tg_op = 'UPDATE' and new.verified_owner is distinct from old.verified_owner then
    if coalesce(auth.role(), '') in ('authenticated', 'anon') then
      new.verified_owner := old.verified_owner;
    end if;
  end if;
  return new;
end;
$$;

create trigger trg_protect_verified_flag
  before insert or update on public.properties
  for each row execute function public.protect_verified_flag();

-- 5. Private Owner Contacts Table
create table public.property_contacts (
  property_id uuid primary key references public.properties (id) on delete cascade,
  owner_id text not null references public.profiles (id) on delete cascade,
  owner_email text not null,
  owner_phone text not null check (char_length(regexp_replace(owner_phone, '\D', '', 'g')) >= 10),
  created_at timestamptz not null default now()
);

alter table public.property_contacts enable row level security;

create policy "Owner inserts own contact"
  on public.property_contacts for insert
  with check ((select public.clerk_user_id()) = owner_id);

create policy "Owner updates own contact"
  on public.property_contacts for update
  using ((select public.clerk_user_id()) = owner_id)
  with check ((select public.clerk_user_id()) = owner_id);

-- 6. Visit Requests
create table public.visit_requests (
  id uuid primary key default gen_random_uuid(),
  property_id uuid not null references public.properties (id) on delete cascade,
  owner_id text not null references public.profiles (id) on delete cascade,
  tenant_id text not null references public.profiles (id) on delete cascade,
  tenant_name text not null,
  tenant_email text not null,
  timeline text not null,
  occupant_profile text not null check (occupant_profile in ('Family', 'Working Professionals', 'Bachelors', 'Students')),
  visit_slot text not null,
  budget_confirmed boolean not null check (budget_confirmed = true),
  intro_note text not null check (char_length(trim(intro_note)) >= 15),
  status text not null default 'Pending' check (status in ('Pending', 'Accepted', 'Declined', 'Spam')),
  created_at timestamptz not null default now(),
  unique (property_id, tenant_id)
);

alter table public.visit_requests enable row level security;

create policy "Tenant reads own requests"
  on public.visit_requests for select
  using ((select public.clerk_user_id()) = tenant_id);

create policy "Owner reads requests for own listings"
  on public.visit_requests for select
  using ((select public.clerk_user_id()) = owner_id);

create or replace function public.validate_visit_request()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prop public.properties%rowtype;
begin
  select * into v_prop from public.properties where id = new.property_id;
  if not found then
    raise exception 'Property not found.';
  end if;
  if v_prop.status <> 'Available' then
    raise exception 'This property is occupied and no longer accepts visit requests.';
  end if;
  if new.occupant_profile = 'Family' and not v_prop.rule_family then
    raise exception 'This property does not accept Family profiles.';
  end if;
  if new.occupant_profile = 'Working Professionals' and not v_prop.rule_working_professionals then
    raise exception 'This property does not accept Working Professionals.';
  end if;
  if new.occupant_profile in ('Bachelors', 'Students') and not v_prop.rule_bachelors then
    raise exception 'This property does not accept Bachelors or Students.';
  end if;

  new.owner_id := v_prop.owner_id;
  new.status := 'Pending';
  return new;
end;
$$;

create trigger trg_validate_visit_request
  before insert on public.visit_requests
  for each row execute function public.validate_visit_request();

create policy "Tenants can insert own visit requests"
  on public.visit_requests for insert
  with check (
    (select public.clerk_user_id()) = tenant_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'tenant'
    )
  );

create policy "Owners can update request status for own listings"
  on public.visit_requests for update
  using ((select public.clerk_user_id()) = owner_id)
  with check ((select public.clerk_user_id()) = owner_id);

-- Private contact SELECT policy (owner or Accepted tenant only)
create policy "Owner or accepted tenant can read private contact"
  on public.property_contacts for select
  using (
    (select public.clerk_user_id()) = owner_id
    or exists (
      select 1 from public.visit_requests vr
      where vr.property_id = property_contacts.property_id
        and vr.tenant_id = (select public.clerk_user_id())
        and vr.status = 'Accepted'
    )
  );

-- 7. Notifications
create table public.notifications (
  id uuid primary key default gen_random_uuid(),
  recipient_id text not null references public.profiles (id) on delete cascade,
  recipient_email text not null,
  subject text not null,
  body text not null,
  created_at timestamptz not null default now()
);

alter table public.notifications enable row level security;

create policy "Users read only own notifications"
  on public.notifications for select
  using ((select public.clerk_user_id()) = recipient_id);

create policy "Authenticated users can insert notifications"
  on public.notifications for insert
  with check (auth.role() = 'authenticated');

-- 8. Storage Policies for property-photos using Clerk user ID
insert into storage.buckets (id, name, public)
values ('property-photos', 'property-photos', true)
on conflict (id) do nothing;

drop policy if exists "Public read property photos" on storage.objects;
create policy "Public read property photos"
  on storage.objects for select
  using (bucket_id = 'property-photos');

drop policy if exists "Landlords upload own photos" on storage.objects;
create policy "Landlords upload own photos"
  on storage.objects for insert
  with check (
    bucket_id = 'property-photos'
    and (select public.clerk_user_id()) = (storage.foldername(name))[1]
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'landlord'
    )
  );

drop policy if exists "Landlords delete own photos" on storage.objects;
create policy "Landlords delete own photos"
  on storage.objects for delete
  using (
    bucket_id = 'property-photos'
    and (select public.clerk_user_id()) = (storage.foldername(name))[1]
  );

-- 9. Listing Flags + >20 Unique Flags Ban & Cascade Removal (Owner)
create table public.listing_flags (
  id uuid primary key default gen_random_uuid(),
  property_id uuid not null references public.properties (id) on delete cascade,
  reporter_id text not null references public.profiles (id) on delete cascade,
  reporter_email text not null,
  reason text not null check (reason in (
    'Broker / Agent has listed this flat',
    'Flat is no longer vacant',
    'Misleading photos or details',
    'Other'
  )),
  note text not null default '' check (char_length(note) <= 300),
  created_at timestamptz not null default now(),
  unique (property_id, reporter_id)
);

alter table public.listing_flags enable row level security;

create policy "Tenants can submit own flags"
  on public.listing_flags for insert
  with check (
    (select public.clerk_user_id()) = reporter_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'tenant'
    )
  );

create policy "Users read only own flags"
  on public.listing_flags for select
  using ((select public.clerk_user_id()) = reporter_id);

create or replace function public.get_property_flag_counts()
returns table (property_id uuid, flag_count bigint)
language sql
security definer
set search_path = public
as $$
  select lf.property_id, count(*)::bigint as flag_count
  from public.listing_flags lf
  group by lf.property_id;
$$;

grant execute on function public.get_property_flag_counts() to anon, authenticated;

create or replace function public.handle_property_flag_threshold()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count bigint;
  v_owner_id text;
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

      -- Deletes profile & cascades ALL properties, contacts, requests, flags, notifications.
      -- (Deleting the Clerk login itself requires a backend call with Clerk's secret key,
      --  and banned_identifiers permanently blocks them from using Owner2Tenant again.)
      delete from public.profiles where id = v_owner_id;
    else
      delete from public.properties where id = new.property_id;
    end if;
  end if;

  return new;
end;
$$;

create trigger trg_property_flag_threshold
  after insert on public.listing_flags
  for each row execute function public.handle_property_flag_threshold();

-- 10. Tenant Flags + >20 Unique Flags Ban & Cascade Removal (Tenant)
create table public.tenant_flags (
  id uuid primary key default gen_random_uuid(),
  tenant_id text not null references public.profiles (id) on delete cascade,
  reporter_id text not null references public.profiles (id) on delete cascade,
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

create policy "Owners can flag tenants"
  on public.tenant_flags for insert
  with check (
    (select public.clerk_user_id()) = reporter_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'landlord'
    )
  );

create policy "Users read only own tenant flags"
  on public.tenant_flags for select
  using ((select public.clerk_user_id()) = reporter_id);

create or replace function public.get_tenant_flag_counts()
returns table (tenant_id text, flag_count bigint)
language sql
security definer
set search_path = public
as $$
  select tf.tenant_id, count(*)::bigint as flag_count
  from public.tenant_flags tf
  group by tf.tenant_id;
$$;

grant execute on function public.get_tenant_flag_counts() to authenticated;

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

    delete from public.profiles where id = new.tenant_id;
  end if;

  return new;
end;
$$;

create trigger trg_tenant_flag_threshold
  after insert on public.tenant_flags
  for each row execute function public.handle_tenant_flag_threshold();
