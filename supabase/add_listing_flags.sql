-- ============================================================================
-- Owner2Tenant — Add Listing Flags / Red-Flag Reporting Table
-- Run this snippet in Supabase Dashboard -> SQL Editor.
-- Safe to re-run (idempotent). Does not modify existing tables or data.
-- ============================================================================

create table if not exists public.listing_flags (
  id uuid primary key default gen_random_uuid(),
  property_id uuid not null references public.properties (id) on delete cascade,
  reporter_id uuid not null references public.profiles (id) on delete cascade,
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

drop policy if exists "Tenants can submit own flags" on public.listing_flags;
create policy "Tenants can submit own flags"
  on public.listing_flags for insert
  with check (
    auth.uid() = reporter_id
    and exists (select 1 from public.profiles where id = auth.uid() and role = 'tenant')
  );

drop policy if exists "Users read only own flags" on public.listing_flags;
create policy "Users read only own flags"
  on public.listing_flags for select
  using (auth.uid() = reporter_id);

-- Also return an anonymous flag count per property via a safe read-only RPC
-- (never reveals reporter identity or emails to anyone).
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
