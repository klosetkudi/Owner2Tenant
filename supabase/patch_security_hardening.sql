-- ============================================================================
-- Owner2Tenant — Non-Destructive Security Hardening Patch (for existing live DB)
-- Preserves all existing profiles, listings, requests, and flags.
-- Run this in Supabase Dashboard -> SQL Editor if you already ran
-- switch_to_clerk_auth.sql earlier.
-- ============================================================================

-- 0. Forensic check query (run separately first if the site already had real owners):
--    select vr.id, vr.property_id, vr.owner_id as req_owner, p.owner_id as prop_owner,
--           vr.tenant_id, vr.status, vr.created_at
--    from public.visit_requests vr
--    left join public.properties p on p.id = vr.property_id
--    where vr.owner_id is distinct from p.owner_id;

-- 1. Verified Clerk email helpers (requires Clerk session token claims:
--    {"email":"{{user.primary_email_address}}","email_verified":"{{user.email_verified}}"})
create or replace function public.clerk_email()
returns text language sql stable as $$
  select lower(trim(coalesce(auth.jwt() ->> 'email', '')));
$$;

create or replace function public.clerk_email_verified()
returns boolean language sql stable as $$
  select lower(coalesce(auth.jwt() ->> 'email_verified', 'false')) = 'true';
$$;

-- 2. Remove public account enumeration RPC
drop function if exists public.check_registration_allowed(text, text);

-- 3. Manual moderation queue (replaces auto-ban & auto-delete triggers)
create table if not exists public.moderation_queue (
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
revoke all on public.banned_identifiers from public, anon, authenticated;

-- 4. Lock down table & column privileges (CRITICAL FIX: owner contacts leak + fake notifications)
revoke all on public.profiles from public, anon, authenticated;
grant select, insert, delete on public.profiles to authenticated;

drop policy if exists "Users can delete own profile when no open review" on public.profiles;
create policy "Users can delete own profile when no open review"
  on public.profiles for delete
  to authenticated
  using ((select public.clerk_user_id()) = id);

create unique index if not exists idx_profiles_email_lower_unique
  on public.profiles (lower(email));

revoke all on public.properties from public, anon, authenticated;
grant select on public.properties to anon, authenticated;
grant insert, delete on public.properties to authenticated;
grant update (
  title, locality, pincode, bhk, area_sqft, furnishing, rent, deposit,
  maintenance, available_from, photo_url, description,
  rule_family, rule_working_professionals, rule_bachelors, rule_pets, rule_veg_only,
  feat_near_metro, feat_newly_renovated, feat_gated_society, status
) on public.properties to authenticated;

revoke all on public.property_contacts from public, anon, authenticated;
grant select, insert on public.property_contacts to authenticated;
grant update (owner_phone) on public.property_contacts to authenticated;

revoke all on public.visit_requests from public, anon, authenticated;
grant select, insert on public.visit_requests to authenticated;
grant update (status) on public.visit_requests to authenticated;

revoke all on public.notifications from public, anon, authenticated;
grant select on public.notifications to authenticated;
drop policy if exists "Authenticated users can insert notifications" on public.notifications;

revoke all on public.listing_flags from public, anon, authenticated;
grant select, insert on public.listing_flags to authenticated;

revoke all on public.tenant_flags from public, anon, authenticated;
grant select, insert on public.tenant_flags to authenticated;

-- 5. Triple-lock property_contacts SELECT policy against forged requests
drop policy if exists "Owner or accepted tenant can read private contact" on public.property_contacts;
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

-- 6. Harden all BEFORE INSERT/UPDATE/DELETE triggers
create or replace function public.guard_profile_insert()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_sub text;
  v_email text;
  v_phone text;
begin
  v_sub := public.clerk_user_id();
  if v_sub is null then raise exception 'Authentication required.'; end if;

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
    where identifier_type = 'email' and identifier_hash = public.hash_identifier(v_email)
  ) or exists (
    select 1 from public.banned_identifiers
    where identifier_type = 'phone' and identifier_hash = public.hash_identifier(v_phone)
  ) then
    raise exception 'This account cannot be registered. Contact flatconnectio@gmail.com if you believe this is a mistake.';
  end if;

  if exists (select 1 from public.profiles where lower(email) = v_email) then
    raise exception 'An account with this email already exists.';
  end if;

  if exists (select 1 from public.profiles where public.normalize_phone(phone) = v_phone) then
    raise exception 'An account with this mobile number already exists.';
  end if;

  new.id := v_sub;
  new.email := v_email;
  new.phone := v_phone;
  new.full_name := trim(new.full_name);
  return new;
end;
$$;

drop trigger if exists trg_guard_profile_insert on public.profiles;
create trigger trg_guard_profile_insert
  before insert on public.profiles
  for each row execute function public.guard_profile_insert();

create or replace function public.guard_profile_delete()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_guard_profile_delete on public.profiles;
create trigger trg_guard_profile_delete
  before delete on public.profiles
  for each row execute function public.guard_profile_delete();

create or replace function public.guard_property_write()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_protect_verified_flag on public.properties;
drop trigger if exists trg_guard_property_write on public.properties;
create trigger trg_guard_property_write
  before insert or update on public.properties
  for each row execute function public.guard_property_write();

create or replace function public.guard_property_delete()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_guard_property_delete on public.properties;
create trigger trg_guard_property_delete
  before delete on public.properties
  for each row execute function public.guard_property_delete();

create or replace function public.guard_property_contact_write()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_guard_property_contact_write on public.property_contacts;
create trigger trg_guard_property_contact_write
  before insert or update on public.property_contacts
  for each row execute function public.guard_property_contact_write();

create or replace function public.validate_visit_request()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_prop public.properties%rowtype;
  v_prof public.profiles%rowtype;
begin
  select * into v_prof from public.profiles where id = public.clerk_user_id();
  if not found or v_prof.role <> 'tenant' then
    raise exception 'Only registered tenants can submit visit requests.';
  end if;
  select * into v_prop from public.properties where id = new.property_id;
  if not found then raise exception 'Property not found.'; end if;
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

create or replace function public.guard_visit_request_update()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_guard_visit_request_update on public.visit_requests;
create trigger trg_guard_visit_request_update
  before update on public.visit_requests
  for each row execute function public.guard_visit_request_update();

-- 7. Server-side notification triggers (owner on new request; tenant on Accept/Decline)
create or replace function public.notify_owner_on_visit_request()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_notify_owner_on_visit_request on public.visit_requests;
create trigger trg_notify_owner_on_visit_request
  after insert on public.visit_requests
  for each row execute function public.notify_owner_on_visit_request();

create or replace function public.notify_tenant_on_request_update()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_notify_tenant_on_request_update on public.visit_requests;
create trigger trg_notify_tenant_on_request_update
  after update on public.visit_requests
  for each row execute function public.notify_tenant_on_request_update();

-- 8. Storage bucket limits (2 MB max, JPG/PNG/WebP only)
update storage.buckets
set file_size_limit = 2097152,
    allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp']
where id = 'property-photos';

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

-- 9. Hardened flag triggers (manual review queue, prior-request check for tenant flags)
create or replace function public.guard_listing_flag_insert()
returns trigger language plpgsql security definer set search_path = public as $$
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

drop trigger if exists trg_guard_listing_flag_insert on public.listing_flags;
create trigger trg_guard_listing_flag_insert
  before insert on public.listing_flags
  for each row execute function public.guard_listing_flag_insert();

create or replace function public.guard_tenant_flag_insert()
returns trigger language plpgsql security definer set search_path = public as $$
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
    where vr.owner_id = v_prof.id and vr.tenant_id = new.tenant_id
  ) then
    raise exception 'You can only flag tenants who have submitted a visit request on your listing.';
  end if;
  new.reporter_id := v_prof.id;
  new.reporter_email := v_prof.email;
  return new;
end;
$$;

drop trigger if exists trg_guard_tenant_flag_insert on public.tenant_flags;
create trigger trg_guard_tenant_flag_insert
  before insert on public.tenant_flags
  for each row execute function public.guard_tenant_flag_insert();

create or replace function public.get_property_flag_counts()
returns table (property_id uuid, flag_count bigint)
language sql security definer set search_path = public as $$
  select lf.property_id, count(*)::bigint as flag_count
  from public.listing_flags lf
  join public.properties p on p.id = lf.property_id
  where p.status = 'Available'
  group by lf.property_id;
$$;

grant execute on function public.get_property_flag_counts() to anon, authenticated;

create or replace function public.get_tenant_flag_counts()
returns table (tenant_id text, flag_count bigint)
language sql security definer set search_path = public as $$
  select tf.tenant_id, count(*)::bigint as flag_count
  from public.tenant_flags tf
  where exists (
    select 1 from public.profiles p
    where p.id = public.clerk_user_id() and p.role = 'landlord'
  )
  and exists (
    select 1 from public.visit_requests vr
    where vr.owner_id = public.clerk_user_id() and vr.tenant_id = tf.tenant_id
  )
  group by tf.tenant_id;
$$;

revoke all on function public.get_tenant_flag_counts() from public, anon;
grant execute on function public.get_tenant_flag_counts() to authenticated;

create or replace function public.handle_property_flag_threshold()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_count bigint;
  v_owner_id text;
begin
  select count(*) into v_count from public.listing_flags where property_id = new.property_id;
  if v_count > 20 then
    select owner_id into v_owner_id from public.properties where id = new.property_id;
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

drop trigger if exists trg_property_flag_threshold on public.listing_flags;
create trigger trg_property_flag_threshold
  after insert on public.listing_flags
  for each row execute function public.handle_property_flag_threshold();

create or replace function public.handle_tenant_flag_threshold()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_count bigint;
begin
  select count(*) into v_count from public.tenant_flags where tenant_id = new.tenant_id;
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

drop trigger if exists trg_tenant_flag_threshold on public.tenant_flags;
create trigger trg_tenant_flag_threshold
  after insert on public.tenant_flags
  for each row execute function public.handle_tenant_flag_threshold();

-- 10. Admin-ONLY ban & removal helper
create or replace function public.admin_ban_and_remove_user(p_user_id text, p_reason text default 'Confirmed moderation violation')
returns void language plpgsql security definer set search_path = public as $$
declare
  v_prof public.profiles%rowtype;
  v_contact_rec record;
begin
  select * into v_prof from public.profiles where id = p_user_id;
  if not found then raise exception 'User profile % not found.', p_user_id; end if;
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
      from public.property_contacts where owner_id = p_user_id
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

-- 11. Performance indexes (idempotent)
create index if not exists idx_properties_status_created on public.properties (status, created_at desc);
create index if not exists idx_properties_pincode on public.properties (pincode) where status = 'Available';
create index if not exists idx_properties_owner on public.properties (owner_id);
create index if not exists idx_visit_requests_owner on public.visit_requests (owner_id, created_at desc);
create index if not exists idx_visit_requests_tenant on public.visit_requests (tenant_id, created_at desc);
create index if not exists idx_notifications_recipient on public.notifications (recipient_id, created_at desc);
