-- ============================================================================
-- Owner2Tenant — Auto-Removal (>20 Flags), Tenant Flags & Occupied Privacy
-- Run this snippet in Supabase Dashboard -> SQL Editor.
-- Safe to re-run (idempotent). Does not delete any existing live rows.
-- ============================================================================

-- 1. Hide any Occupied listings from public/tenants at the database RLS level
drop policy if exists "Anyone can read listings without private contacts" on public.properties;
drop policy if exists "Public reads only Available listings" on public.properties;
create policy "Public reads only Available listings"
  on public.properties for select
  using (status = 'Available' or auth.uid() = owner_id);

-- 2. Auto-delete a PROPERTY from Supabase once flagged by more than 20 users
--    (cascades to property_contacts, visit_requests, and listing_flags)
create or replace function public.handle_property_flag_threshold()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  v_count bigint;
begin
  select count(*) into v_count
  from public.listing_flags
  where property_id = new.property_id;

  if v_count > 20 then
    delete from public.properties where id = new.property_id;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_property_flag_threshold on public.listing_flags;
create trigger trg_property_flag_threshold
  after insert on public.listing_flags
  for each row execute function public.handle_property_flag_threshold();

-- 3. Tenant Flags table (landlords can red-flag suspicious/broker/spam tenants)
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

-- 4. Auto-delete a TENANT profile & account once flagged by more than 20 landlords
--    (cascades through profiles -> visit_requests, notifications, flags)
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
    delete from auth.users where id = new.tenant_id;
  end if;

  return new;
end;
$$;

drop trigger if exists trg_tenant_flag_threshold on public.tenant_flags;
create trigger trg_tenant_flag_threshold
  after insert on public.tenant_flags
  for each row execute function public.handle_tenant_flag_threshold();
