-- ============================================================================
-- Owner2Tenant — Hardened Clerk + Supabase Third-Party Auth Schema
--
-- PREREQUISITES (must be done before testing logins):
-- 1. In Clerk Dashboard -> Integrations -> Supabase: activate the integration
--    (adds role="authenticated" claim to Clerk session tokens).
-- 2. In Clerk Dashboard -> Sessions -> Customize session token: add:
--      {
--        "email": "{{user.primary_email_address}}",
--        "email_verified": "{{user.email_verified}}"
--      }
-- 3. In Supabase Dashboard -> Authentication -> Sign In / Providers ->
--    Third-Party Auth -> Add provider -> Clerk -> paste your Clerk Domain.
-- 4. For production launch: switch from pk_test_... to Clerk Production
--    (pk_live_...) and update Supabase Third-Party Auth to your prod domain.
--
-- WARNING:
-- This script DROPS and recreates the Owner2Tenant public tables using TEXT
-- user IDs (auth.jwt() ->> 'sub'). For an existing live Clerk+Supabase DB
-- where you want to keep data, run supabase/patch_security_hardening.sql instead.
-- ============================================================================

-- 0. Drop old objects in dependency order
drop trigger if exists on_auth_user_created on auth.users;
drop function if exists public.handle_new_user();
drop function if exists public.check_registration_allowed(text, text);
drop function if exists public.get_tenant_flag_counts();
drop function if exists public.get_property_flag_counts();
drop function if exists public.admin_ban_and_remove_user(text, text);
drop table if exists public.moderation_queue cascade;
drop table if exists public.tenant_flags cascade;
drop table if exists public.listing_flags cascade;
drop table if exists public.notifications cascade;
drop table if exists public.visit_requests cascade;
drop table if exists public.property_contacts cascade;
drop table if exists public.properties cascade;
drop table if exists public.profiles cascade;

-- 1. Helper Functions (pure pg_catalog, zero extensions required)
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

-- Verified Clerk identity helpers (extracted strictly from signed JWT)
create or replace function public.clerk_user_id()
returns text
language sql
stable
as $$
  select nullif(auth.jwt() ->> 'sub', '');
$$;

create or replace function public.clerk_email()
returns text
language sql
stable
as $$
  select lower(trim(coalesce(auth.jwt() ->> 'email', '')));
$$;

create or replace function public.clerk_email_verified()
returns boolean
language sql
stable
as $$
  select lower(coalesce(auth.jwt() ->> 'email_verified', 'false')) = 'true';
$$;

-- 2. Privacy-Preserving Blocklist (admin/trigger only — zero client access)
create table if not exists public.banned_identifiers (
  id uuid primary key default gen_random_uuid(),
  identifier_type text not null check (identifier_type in ('email', 'phone')),
  identifier_hash text not null unique,
  role text not null check (role in ('tenant', 'landlord')),
  reason text not null default 'Confirmed moderation ban',
  banned_at timestamptz not null default now()
);

alter table public.banned_identifiers enable row level security;
revoke all on public.banned_identifiers from public, anon, authenticated;

-- 3. Manual Moderation Queue (replaces automatic account deletion/banning)
create table public.moderation_queue (
  id uuid primary key default gen_random_uuid(),
  target_type text not null check (target_type in ('property', 'tenant')),
  target_id text not null,
  owner_id text,
  flag_count bigint not null default 0,
  status text not null default 'open' check (status in ('open', 'dismissed', 'actioned')),
  notes text not null default '',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (target_type, target_id)
);

alter table public.moderation_queue enable row level security;
revoke all on public.moderation_queue from public, anon, authenticated;

-- 4. User Profiles (Clerk TEXT user ID, JWT-verified email, private phone, locked role)
create table public.profiles (
  id text primary key,
  full_name text not null check (char_length(trim(full_name)) >= 2 and char_length(full_name) <= 100),
  email text not null unique,
  phone text not null default '',
  role text not null check (role in ('tenant', 'landlord')),
  created_at timestamptz not null default now()
);

create unique index idx_profiles_phone_unique
  on public.profiles (public.normalize_phone(phone))
  where public.normalize_phone(phone) <> '';

create unique index idx_profiles_email_lower_unique
  on public.profiles (lower(email));

alter table public.profiles enable row level security;
revoke all on public.profiles from public, anon, authenticated;
grant select, insert, delete on public.profiles to authenticated;

create policy "Users can read own profile"
  on public.profiles for select
  to authenticated
  using ((select public.clerk_user_id()) = id);

create policy "Users can insert own profile once"
  on public.profiles for insert
  to authenticated
  with check ((select public.clerk_user_id()) = id);

create policy "Users can delete own profile when no open review"
  on public.profiles for delete
  to authenticated
  using ((select public.clerk_user_id()) = id);

-- Derive id & email STRICTLY from verified Clerk JWT claims; enforce bans & phone uniqueness
create or replace function public.guard_profile_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_sub text;
  v_email text;
  v_phone text;
begin
  v_sub := public.clerk_user_id();
  if v_sub is null then
    raise exception 'Authentication required.';
  end if;

  v_email := public.clerk_email();
  if v_email = '' then
    raise exception 'Verified email claim missing from session token. Configure {"email":"{{user.primary_email_address}}","email_verified":"{{user.email_verified}}"} in Clerk Dashboard -> Sessions -> Customize session token.';
  end if;

  if not public.clerk_email_verified() then
    raise exception 'Please verify your email address before completing registration.';
  end if;

  v_phone := public.normalize_phone(new.phone);
  if length(v_phone) < 10 or length(v_phone) > 15 then
    raise exception 'Please provide a valid mobile number (10 to 15 digits).';
  end if;

  if exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'email'
      and identifier_hash = public.hash_identifier(v_email)
  ) then
    raise exception 'This account cannot be registered. Contact flatconnectio@gmail.com if you believe this is a mistake.';
  end if;

  if exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'phone'
      and identifier_hash = public.hash_identifier(v_phone)
  ) then
    raise exception 'This account cannot be registered. Contact flatconnectio@gmail.com if you believe this is a mistake.';
  end if;

  if exists (
    select 1 from public.profiles where lower(email) = v_email
  ) then
    raise exception 'An account with this email already exists.';
  end if;

  if exists (
    select 1 from public.profiles where public.normalize_phone(phone) = v_phone
  ) then
    raise exception 'An account with this mobile number already exists.';
  end if;

  -- Force authoritative values from signed JWT (never trust client body)
  new.id := v_sub;
  new.email := v_email;
  new.phone := v_phone;
  new.full_name := trim(new.full_name);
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

-- Block self-delete while an open moderation review exists (prevents evading flags)
create or replace function public.guard_profile_delete()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if coalesce(auth.role(), '') in ('authenticated', 'anon') then
    if exists (
      select 1 from public.moderation_queue mq
      where mq.status = 'open'
        and (
          (mq.target_type = 'tenant' and mq.target_id = old.id)
          or (mq.target_type = 'property' and mq.owner_id = old.id)
        )
    ) then
      raise exception 'Account deletion requires manual review while a moderation report is open. Email flatconnectio@gmail.com.';
    end if;
  end if;
  return old;
end;
$$;

create trigger trg_guard_profile_delete
  before delete on public.profiles
  for each row execute function public.guard_profile_delete();

-- 5. Public Properties Table (NO phone number or email stored here)
create table public.properties (
  id uuid primary key default gen_random_uuid(),
  owner_id text not null references public.profiles (id) on delete cascade,
  owner_name text not null,
  title text not null check (char_length(trim(title)) >= 5 and char_length(title) <= 140),
  locality text not null check (char_length(trim(locality)) >= 2 and char_length(locality) <= 100),
  pincode text not null check (pincode ~ '^[0-9]{6}$'),
  bhk text not null check (bhk in ('1 BHK', '2 BHK', '3 BHK')),
  area_sqft integer not null check (area_sqft >= 200 and area_sqft <= 20000),
  furnishing text not null check (furnishing in ('Fully Furnished', 'Semi-Furnished', 'Unfurnished')),
  rent integer not null check (rent >= 5000 and rent <= 5000000),
  deposit integer not null check (deposit >= 0 and deposit <= 50000000),
  maintenance integer not null default 0 check (maintenance >= 0 and maintenance <= 500000),
  available_from text not null default 'Immediate' check (char_length(available_from) <= 60),
  photo_url text not null default '' check (
    photo_url = ''
    or photo_url ~* '^https?://'
  ),
  description text not null check (char_length(trim(description)) >= 15 and char_length(description) <= 2000),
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

create index idx_properties_status_created on public.properties (status, created_at desc);
create index idx_properties_pincode on public.properties (pincode) where status = 'Available';
create index idx_properties_owner on public.properties (owner_id);

alter table public.properties enable row level security;
revoke all on public.properties from public, anon, authenticated;
grant select on public.properties to anon, authenticated;
grant insert, delete on public.properties to authenticated;
grant update (
  title, locality, pincode, bhk, area_sqft, furnishing, rent, deposit,
  maintenance, available_from, photo_url, description,
  rule_family, rule_working_professionals, rule_bachelors, rule_pets, rule_veg_only,
  feat_near_metro, feat_newly_renovated, feat_gated_society, status
) on public.properties to authenticated;

create policy "Public reads only Available listings"
  on public.properties for select
  using (status = 'Available' or (select public.clerk_user_id()) = owner_id);

create policy "Only owners can create own listings"
  on public.properties for insert
  to authenticated
  with check (
    (select public.clerk_user_id()) = owner_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'landlord'
    )
  );

create policy "Owners can update own listings"
  on public.properties for update
  to authenticated
  using ((select public.clerk_user_id()) = owner_id)
  with check ((select public.clerk_user_id()) = owner_id);

create policy "Owners can delete own listings"
  on public.properties for delete
  to authenticated
  using ((select public.clerk_user_id()) = owner_id);

-- Enforce authoritative owner_id/owner_name & block client-side verified_owner tampering
create or replace function public.guard_property_write()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prof public.profiles%rowtype;
begin
  if coalesce(auth.role(), '') in ('authenticated', 'anon') then
    if tg_op = 'INSERT' then
      select * into v_prof from public.profiles where id = public.clerk_user_id();
      if not found or v_prof.role <> 'landlord' then
        raise exception 'Only registered owners can publish listings.';
      end if;
      new.owner_id := v_prof.id;
      new.owner_name := v_prof.full_name;
      new.verified_owner := false;
    elsif tg_op = 'UPDATE' then
      if new.id is distinct from old.id
        or new.owner_id is distinct from old.owner_id
        or new.owner_name is distinct from old.owner_name
        or new.created_at is distinct from old.created_at
      then
        raise exception 'Ownership and identity fields on listings cannot be modified.';
      end if;
      new.verified_owner := old.verified_owner;
    end if;
  end if;
  return new;
end;
$$;

create trigger trg_guard_property_write
  before insert or update on public.properties
  for each row execute function public.guard_property_write();

-- Block deleting a listing while an open moderation report exists (prevents clearing flags)
create or replace function public.guard_property_delete()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if coalesce(auth.role(), '') in ('authenticated', 'anon') then
    if exists (
      select 1 from public.moderation_queue mq
      where mq.status = 'open'
        and mq.target_type = 'property'
        and mq.target_id = old.id::text
    ) then
      raise exception 'This listing cannot be deleted while a moderation report is open. Email flatconnectio@gmail.com.';
    end if;
  end if;
  return old;
end;
$$;

create trigger trg_guard_property_delete
  before delete on public.properties
  for each row execute function public.guard_property_delete();

-- 6. Private Owner Contacts Table
create table public.property_contacts (
  property_id uuid primary key references public.properties (id) on delete cascade,
  owner_id text not null references public.profiles (id) on delete cascade,
  owner_email text not null,
  owner_phone text not null check (char_length(regexp_replace(owner_phone, '\D', '', 'g')) >= 10),
  created_at timestamptz not null default now()
);

alter table public.property_contacts enable row level security;
revoke all on public.property_contacts from public, anon, authenticated;
grant select, insert on public.property_contacts to authenticated;
grant update (owner_phone) on public.property_contacts to authenticated;

create policy "Owner inserts own contact"
  on public.property_contacts for insert
  to authenticated
  with check ((select public.clerk_user_id()) = owner_id);

create policy "Owner updates own contact"
  on public.property_contacts for update
  to authenticated
  using ((select public.clerk_user_id()) = owner_id)
  with check ((select public.clerk_user_id()) = owner_id);

create or replace function public.guard_property_contact_write()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prof public.profiles%rowtype;
  v_prop_owner text;
begin
  if coalesce(auth.role(), '') in ('authenticated', 'anon') then
    if tg_op = 'INSERT' then
      select * into v_prof from public.profiles where id = public.clerk_user_id();
      if not found or v_prof.role <> 'landlord' then
        raise exception 'Only registered owners can attach private contacts.';
      end if;
      select owner_id into v_prop_owner from public.properties where id = new.property_id;
      if v_prop_owner is null or v_prop_owner <> v_prof.id then
        raise exception 'You can only set contact details for your own listing.';
      end if;
      new.owner_id := v_prof.id;
      new.owner_email := v_prof.email;
    elsif tg_op = 'UPDATE' then
      if new.property_id is distinct from old.property_id
        or new.owner_id is distinct from old.owner_id
        or new.owner_email is distinct from old.owner_email
        or new.created_at is distinct from old.created_at
      then
        raise exception 'Only phone number can be updated on private contact.';
      end if;
    end if;
  end if;
  new.owner_phone := public.normalize_phone(new.owner_phone);
  if length(new.owner_phone) < 10 or length(new.owner_phone) > 15 then
    raise exception 'Please provide a valid contact phone number (10 to 15 digits).';
  end if;
  return new;
end;
$$;

create trigger trg_guard_property_contact_write
  before insert or update on public.property_contacts
  for each row execute function public.guard_property_contact_write();

-- 7. Visit Requests (COLUMN-LOCKED UPDATE: owners can ONLY change status!)
create table public.visit_requests (
  id uuid primary key default gen_random_uuid(),
  property_id uuid not null references public.properties (id) on delete cascade,
  owner_id text not null references public.profiles (id) on delete cascade,
  tenant_id text not null references public.profiles (id) on delete cascade,
  tenant_name text not null,
  tenant_email text not null,
  timeline text not null check (char_length(timeline) <= 60),
  occupant_profile text not null check (occupant_profile in ('Family', 'Working Professionals', 'Bachelors', 'Students')),
  visit_slot text not null check (char_length(visit_slot) <= 80),
  budget_confirmed boolean not null check (budget_confirmed = true),
  intro_note text not null check (char_length(trim(intro_note)) >= 15 and char_length(intro_note) <= 600),
  status text not null default 'Pending' check (status in ('Pending', 'Accepted', 'Declined', 'Spam')),
  created_at timestamptz not null default now(),
  unique (property_id, tenant_id)
);

create index idx_visit_requests_owner on public.visit_requests (owner_id, created_at desc);
create index idx_visit_requests_tenant on public.visit_requests (tenant_id, created_at desc);

alter table public.visit_requests enable row level security;
revoke all on public.visit_requests from public, anon, authenticated;
grant select, insert on public.visit_requests to authenticated;
-- CRITICAL: Owners may ONLY update the status column (prevents property_id/tenant_id hijack)
grant update (status) on public.visit_requests to authenticated;

create policy "Tenant reads own requests"
  on public.visit_requests for select
  to authenticated
  using ((select public.clerk_user_id()) = tenant_id);

create policy "Owner reads requests for own listings"
  on public.visit_requests for select
  to authenticated
  using ((select public.clerk_user_id()) = owner_id);

create policy "Tenants can insert own visit requests"
  on public.visit_requests for insert
  to authenticated
  with check (
    (select public.clerk_user_id()) = tenant_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'tenant'
    )
  );

create policy "Owners can update request status for own listings"
  on public.visit_requests for update
  to authenticated
  using ((select public.clerk_user_id()) = owner_id)
  with check ((select public.clerk_user_id()) = owner_id);

-- Force authoritative tenant/owner fields on INSERT
create or replace function public.validate_visit_request()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prop public.properties%rowtype;
  v_prof public.profiles%rowtype;
begin
  select * into v_prof from public.profiles where id = public.clerk_user_id();
  if not found or v_prof.role <> 'tenant' then
    raise exception 'Only registered tenants can submit visit requests.';
  end if;

  select * into v_prop from public.properties where id = new.property_id;
  if not found then
    raise exception 'Property not found.';
  end if;
  if v_prop.owner_id = v_prof.id then
    raise exception 'You cannot submit a visit request for your own property.';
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
  new.tenant_id := v_prof.id;
  new.tenant_name := v_prof.full_name;
  new.tenant_email := v_prof.email;
  new.status := 'Pending';
  return new;
end;
$$;

create trigger trg_validate_visit_request
  before insert on public.visit_requests
  for each row execute function public.validate_visit_request();

-- DEFENSE IN DEPTH: Block any column change other than status & lock transitions
create or replace function public.guard_visit_request_update()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if new.id is distinct from old.id
    or new.property_id is distinct from old.property_id
    or new.owner_id is distinct from old.owner_id
    or new.tenant_id is distinct from old.tenant_id
    or new.tenant_name is distinct from old.tenant_name
    or new.tenant_email is distinct from old.tenant_email
    or new.timeline is distinct from old.timeline
    or new.occupant_profile is distinct from old.occupant_profile
    or new.visit_slot is distinct from old.visit_slot
    or new.budget_confirmed is distinct from old.budget_confirmed
    or new.intro_note is distinct from old.intro_note
    or new.created_at is distinct from old.created_at
  then
    raise exception 'Only visit request status may be updated.';
  end if;

  if old.status <> 'Pending' and new.status is distinct from old.status then
    raise exception 'Finalized visit requests cannot be changed.';
  end if;

  if new.status not in ('Pending', 'Accepted', 'Declined', 'Spam') then
    raise exception 'Invalid visit request status.';
  end if;

  return new;
end;
$$;

create trigger trg_guard_visit_request_update
  before update on public.visit_requests
  for each row execute function public.guard_visit_request_update();

-- Private contact SELECT policy (triple-checked against properties.owner_id!)
create policy "Owner or accepted tenant can read private contact"
  on public.property_contacts for select
  to authenticated
  using (
    (select public.clerk_user_id()) = owner_id
    or exists (
      select 1
      from public.visit_requests vr
      join public.properties p on p.id = vr.property_id
      where vr.property_id = property_contacts.property_id
        and vr.owner_id = property_contacts.owner_id
        and p.owner_id = property_contacts.owner_id
        and vr.tenant_id = (select public.clerk_user_id())
        and vr.status = 'Accepted'
    )
  );

-- 8. In-App Notifications (SERVER-TRIGGER ONLY — zero client inserts!)
create table public.notifications (
  id uuid primary key default gen_random_uuid(),
  recipient_id text not null references public.profiles (id) on delete cascade,
  recipient_email text not null,
  subject text not null,
  body text not null,
  created_at timestamptz not null default now()
);

create index idx_notifications_recipient on public.notifications (recipient_id, created_at desc);

alter table public.notifications enable row level security;
revoke all on public.notifications from public, anon, authenticated;
grant select on public.notifications to authenticated;

create policy "Users read only own notifications"
  on public.notifications for select
  to authenticated
  using ((select public.clerk_user_id()) = recipient_id);

-- Notify owner immediately on new visit request
create or replace function public.notify_owner_on_visit_request()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_owner_email text;
  v_prop_title text;
begin
  select email into v_owner_email from public.profiles where id = new.owner_id;
  select title into v_prop_title from public.properties where id = new.property_id;

  if v_owner_email is not null then
    insert into public.notifications (recipient_id, recipient_email, subject, body)
    values (
      new.owner_id,
      v_owner_email,
      'New Visit Request: ' || coalesce(v_prop_title, 'Your Listing'),
      new.tenant_name || ' (' || new.occupant_profile || ', ' || new.timeline || ') requested a visit slot: ' || new.visit_slot || '. Open your Owners Inbox to review and accept or decline.'
    );
  end if;
  return new;
end;
$$;

create trigger trg_notify_owner_on_visit_request
  after insert on public.visit_requests
  for each row execute function public.notify_owner_on_visit_request();

-- Notify tenant when owner accepts or declines (never exposes 'Spam' status)
create or replace function public.notify_tenant_on_request_update()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prop_title text;
  v_contact public.property_contacts%rowtype;
begin
  if old.status = 'Pending' and new.status = 'Accepted' then
    select title into v_prop_title from public.properties where id = new.property_id;
    select * into v_contact from public.property_contacts where property_id = new.property_id;

    insert into public.notifications (recipient_id, recipient_email, subject, body)
    values (
      new.tenant_id,
      new.tenant_email,
      'Visit Request Accepted: ' || coalesce(v_prop_title, 'Listing'),
      'Your visit request was accepted. Owner contact unlocked: ' ||
      coalesce(v_contact.owner_email || ' / ' || v_contact.owner_phone, 'open My Requests to view.')
    );
  elsif old.status = 'Pending' and new.status = 'Declined' then
    select title into v_prop_title from public.properties where id = new.property_id;

    insert into public.notifications (recipient_id, recipient_email, subject, body)
    values (
      new.tenant_id,
      new.tenant_email,
      'Visit Request Declined: ' || coalesce(v_prop_title, 'Listing'),
      'The owner declined this visit request.'
    );
  end if;
  return new;
end;
$$;

create trigger trg_notify_tenant_on_request_update
  after update on public.visit_requests
  for each row execute function public.notify_tenant_on_request_update();

-- 9. Storage Bucket Limits (2 MB max, JPG/PNG/WebP only)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'property-photos',
  'property-photos',
  true,
  2097152,
  array['image/jpeg', 'image/png', 'image/webp']
)
on conflict (id) do update set
  file_size_limit = excluded.file_size_limit,
  allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Public read property photos" on storage.objects;
create policy "Public read property photos"
  on storage.objects for select
  using (bucket_id = 'property-photos');

drop policy if exists "Landlords upload own photos" on storage.objects;
create policy "Landlords upload own photos"
  on storage.objects for insert
  to authenticated
  with check (
    bucket_id = 'property-photos'
    and (select public.clerk_user_id()) = (storage.foldername(name))[1]
    and lower(storage.extension(name)) in ('jpg', 'jpeg', 'png', 'webp')
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'landlord'
    )
  );

drop policy if exists "Landlords delete own photos" on storage.objects;
create policy "Landlords delete own photos"
  on storage.objects for delete
  to authenticated
  using (
    bucket_id = 'property-photos'
    and (select public.clerk_user_id()) = (storage.foldername(name))[1]
  );

-- 10. Listing Flags (immutable, JWT-backed reporter, queues manual review at >20)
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
revoke all on public.listing_flags from public, anon, authenticated;
grant select, insert on public.listing_flags to authenticated;

create policy "Tenants can submit own flags"
  on public.listing_flags for insert
  to authenticated
  with check (
    (select public.clerk_user_id()) = reporter_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'tenant'
    )
  );

create policy "Users read only own flags"
  on public.listing_flags for select
  to authenticated
  using ((select public.clerk_user_id()) = reporter_id);

create or replace function public.guard_listing_flag_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prof public.profiles%rowtype;
  v_prop public.properties%rowtype;
begin
  select * into v_prof from public.profiles where id = public.clerk_user_id();
  if not found or v_prof.role <> 'tenant' then
    raise exception 'Only registered tenants can flag listings.';
  end if;
  select * into v_prop from public.properties where id = new.property_id;
  if not found or v_prop.status <> 'Available' then
    raise exception 'Listing is not available for flagging.';
  end if;
  if v_prop.owner_id = v_prof.id then
    raise exception 'You cannot flag your own listing.';
  end if;

  new.reporter_id := v_prof.id;
  new.reporter_email := v_prof.email;
  return new;
end;
$$;

create trigger trg_guard_listing_flag_insert
  before insert on public.listing_flags
  for each row execute function public.guard_listing_flag_insert();

-- Anonymous flag counts restricted strictly to Available listings
create or replace function public.get_property_flag_counts()
returns table (property_id uuid, flag_count bigint)
language sql
security definer
set search_path = public
as $$
  select lf.property_id, count(*)::bigint as flag_count
  from public.listing_flags lf
  join public.properties p on p.id = lf.property_id
  where p.status = 'Available'
  group by lf.property_id;
$$;

grant execute on function public.get_property_flag_counts() to anon, authenticated;

-- Queue property for MANUAL moderation review (NO automatic deletion or ban!)
create or replace function public.handle_property_flag_threshold()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count bigint;
  v_owner_id text;
begin
  select count(*) into v_count
  from public.listing_flags
  where property_id = new.property_id;

  if v_count > 20 then
    select owner_id into v_owner_id
    from public.properties
    where id = new.property_id;

    insert into public.moderation_queue (target_type, target_id, owner_id, flag_count, status, updated_at)
    values ('property', new.property_id::text, v_owner_id, v_count, 'open', now())
    on conflict (target_type, target_id) do update
      set flag_count = excluded.flag_count,
          status = case when public.moderation_queue.status = 'dismissed' then 'dismissed' else 'open' end,
          updated_at = now();
  end if;

  return new;
end;
$$;

create trigger trg_property_flag_threshold
  after insert on public.listing_flags
  for each row execute function public.handle_property_flag_threshold();

-- 11. Tenant Flags (requires prior visit request to the owner; manual review at >20)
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
revoke all on public.tenant_flags from public, anon, authenticated;
grant select, insert on public.tenant_flags to authenticated;

create policy "Owners can flag tenants"
  on public.tenant_flags for insert
  to authenticated
  with check (
    (select public.clerk_user_id()) = reporter_id
    and exists (
      select 1 from public.profiles
      where id = (select public.clerk_user_id()) and role = 'landlord'
    )
  );

create policy "Users read only own tenant flags"
  on public.tenant_flags for select
  to authenticated
  using ((select public.clerk_user_id()) = reporter_id);

-- Enforce that the owner can ONLY flag a tenant who submitted a request to them
create or replace function public.guard_tenant_flag_insert()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prof public.profiles%rowtype;
begin
  select * into v_prof from public.profiles where id = public.clerk_user_id();
  if not found or v_prof.role <> 'landlord' then
    raise exception 'Only registered owners can flag tenant profiles.';
  end if;
  if new.tenant_id = v_prof.id then
    raise exception 'You cannot flag yourself.';
  end if;
  if not exists (
    select 1 from public.visit_requests vr
    where vr.owner_id = v_prof.id
      and vr.tenant_id = new.tenant_id
  ) then
    raise exception 'You can only flag tenants who have submitted a visit request on your listing.';
  end if;

  new.reporter_id := v_prof.id;
  new.reporter_email := v_prof.email;
  return new;
end;
$$;

create trigger trg_guard_tenant_flag_insert
  before insert on public.tenant_flags
  for each row execute function public.guard_tenant_flag_insert();

-- Restrict tenant flag counts strictly to owners who received a request from that tenant
create or replace function public.get_tenant_flag_counts()
returns table (tenant_id text, flag_count bigint)
language sql
security definer
set search_path = public
as $$
  select tf.tenant_id, count(*)::bigint as flag_count
  from public.tenant_flags tf
  where exists (
    select 1 from public.profiles p
    where p.id = public.clerk_user_id() and p.role = 'landlord'
  )
  and exists (
    select 1 from public.visit_requests vr
    where vr.owner_id = public.clerk_user_id()
      and vr.tenant_id = tf.tenant_id
  )
  group by tf.tenant_id;
$$;

revoke all on function public.get_tenant_flag_counts() from public, anon;
grant execute on function public.get_tenant_flag_counts() to authenticated;

-- Queue tenant for MANUAL moderation review (NO automatic deletion or ban!)
create or replace function public.handle_tenant_flag_threshold()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count bigint;
begin
  select count(*) into v_count
  from public.tenant_flags
  where tenant_id = new.tenant_id;

  if v_count > 20 then
    insert into public.moderation_queue (target_type, target_id, owner_id, flag_count, status, updated_at)
    values ('tenant', new.tenant_id, null, v_count, 'open', now())
    on conflict (target_type, target_id) do update
      set flag_count = excluded.flag_count,
          status = case when public.moderation_queue.status = 'dismissed' then 'dismissed' else 'open' end,
          updated_at = now();
  end if;

  return new;
end;
$$;

create trigger trg_tenant_flag_threshold
  after insert on public.tenant_flags
  for each row execute function public.handle_tenant_flag_threshold();

-- 12. Admin-ONLY Ban & Removal Helper (run from Supabase SQL Editor / service_role ONLY)
create or replace function public.admin_ban_and_remove_user(p_user_id text, p_reason text default 'Confirmed moderation violation')
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_prof public.profiles%rowtype;
  v_contact_rec record;
begin
  select * into v_prof from public.profiles where id = p_user_id;
  if not found then
    raise exception 'User profile % not found.', p_user_id;
  end if;

  if coalesce(v_prof.email, '') <> '' then
    insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
    values ('email', public.hash_identifier(lower(trim(v_prof.email))), v_prof.role, p_reason)
    on conflict (identifier_hash) do nothing;
  end if;

  if coalesce(public.normalize_phone(v_prof.phone), '') <> '' then
    insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
    values ('phone', public.hash_identifier(public.normalize_phone(v_prof.phone)), v_prof.role, p_reason)
    on conflict (identifier_hash) do nothing;
  end if;

  if v_prof.role = 'landlord' then
    for v_contact_rec in
      select distinct public.normalize_phone(owner_phone) as norm_phone
      from public.property_contacts
      where owner_id = p_user_id
    loop
      if coalesce(v_contact_rec.norm_phone, '') <> '' then
        insert into public.banned_identifiers (identifier_type, identifier_hash, role, reason)
        values ('phone', public.hash_identifier(v_contact_rec.norm_phone), 'landlord', p_reason)
        on conflict (identifier_hash) do nothing;
      end if;
    end loop;
  end if;

  update public.moderation_queue
    set status = 'actioned', notes = p_reason, updated_at = now()
    where (target_type = 'tenant' and target_id = p_user_id)
       or (target_type = 'property' and owner_id = p_user_id);

  delete from public.profiles where id = p_user_id;
end;
$$;

revoke all on function public.admin_ban_and_remove_user(text, text) from public, anon, authenticated;
