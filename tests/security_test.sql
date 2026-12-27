-- ============================================================================
-- Owner2Tenant — Automated PostgreSQL Security & Privilege Regression Suite
-- Run inside a throwaway Postgres 16 database with Supabase auth/storage stubs:
--   1. Load Supabase stub (anon/authenticated/service_role, auth.*, storage.*)
--   2. Load supabase/switch_to_clerk_auth.sql
--      (or old schema + supabase/patch_security_hardening.sql)
--   3. Run this file with psql -v ON_ERROR_STOP=1 -f tests/security_test.sql
-- ============================================================================

\set ON_ERROR_STOP on

-- Helper: switch active JWT claims for simulated role tests
create or replace function pg_temp.set_claims(p_sub text, p_role text, p_email text, p_email_verified text default 'true')
returns void language plpgsql as $$
begin
  perform set_config(
    'request.jwt.claims',
    jsonb_strip_nulls(jsonb_build_object(
      'sub', p_sub,
      'role', p_role,
      'email', p_email,
      'email_verified', p_email_verified
    ))::text,
    false
  );
end;
$$;

-- Helper: assert that a SQL statement raises an error matching SQLSTATE (optional) or message substring (optional)
create or replace function pg_temp.assert_fails(p_label text, p_sql text, p_sqlstate text default null)
returns void language plpgsql as $$
declare
  v_err_state text;
  v_err_msg text;
begin
  begin
    execute p_sql;
  exception when others then
    get stacked diagnostics v_err_state = returned_sqlstate, v_err_msg = message_text;
    if p_sqlstate is not null and v_err_state <> p_sqlstate then
      raise exception '[FAIL] % — expected SQLSTATE %, got % (%)', p_label, p_sqlstate, v_err_state, v_err_msg;
    end if;
    raise notice '[PASS] % (blocked: % - %)', p_label, v_err_state, v_err_msg;
    return;
  end;
  raise exception '[FAIL] % — expected error, but statement succeeded!', p_label;
end;
$$;

-- ---------------------------------------------------------------------------
-- TEST 1: Missing email / unverified email / spoofed email rejected on signup
-- ---------------------------------------------------------------------------
set role authenticated;

-- Missing email claim
select pg_temp.set_claims('clerk_no_email', 'authenticated', null, 'true');
select pg_temp.assert_fails(
  'Signup without email JWT claim',
  $$insert into public.profiles (id, full_name, email, phone, role) values ('clerk_no_email', 'No Email', 'fake@example.com', '9999900001', 'tenant')$$
);

-- Unverified email claim
select pg_temp.set_claims('clerk_unverified', 'authenticated', 'unver@example.com', 'false');
select pg_temp.assert_fails(
  'Signup with email_verified=false',
  $$insert into public.profiles (id, full_name, email, phone, role) values ('clerk_unverified', 'Unver User', 'unver@example.com', '9999900002', 'tenant')$$
);

-- Valid signups: Owner A, Owner B, Tenant 1 (with deliberately spoofed body email/id to prove JWT wins)
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
insert into public.profiles (id, full_name, email, phone, role)
values ('spoofed_id', 'Owner Alpha', 'spoofed@example.com', '+91 98200 11111', 'landlord');

select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
insert into public.profiles (id, full_name, email, phone, role)
values ('owner_b', 'Owner Beta', 'owner.b@example.com', '9820022222', 'landlord');

select pg_temp.set_claims('tenant_1', 'authenticated', 'tenant.1@example.com', 'true');
insert into public.profiles (id, full_name, email, phone, role)
values ('tenant_1', 'Tenant One', 'fake.tenant@example.com', '9820033333', 'tenant');

reset role;

do $$
declare
  v_email text;
begin
  select email into v_email from public.profiles where id = 'owner_a';
  if v_email <> 'owner.a@example.com' then
    raise exception '[FAIL] JWT email did not overwrite spoofed body email: got %', v_email;
  end if;
  select email into v_email from public.profiles where id = 'tenant_1';
  if v_email <> 'tenant.1@example.com' then
    raise exception '[FAIL] JWT email did not overwrite spoofed tenant email: got %', v_email;
  end if;
  if exists (select 1 from public.profiles where id = 'spoofed_id') then
    raise exception '[FAIL] Spoofed profile id was inserted!';
  end if;
  raise notice '[PASS] Legitimate signups succeeded and JWT overwrote spoofed id/email';
end $$;

-- Duplicate phone rejected
set role authenticated;
select pg_temp.set_claims('tenant_dup_phone', 'authenticated', 'dup.phone@example.com', 'true');
select pg_temp.assert_fails(
  'Signup with duplicate phone',
  $$insert into public.profiles (id, full_name, email, phone, role) values ('tenant_dup_phone', 'Dup Phone', 'dup.phone@example.com', '9820033333', 'tenant')$$
);

-- Duplicate email rejected (case-insensitive)
select pg_temp.set_claims('tenant_dup_email', 'authenticated', 'TENANT.1@EXAMPLE.COM', 'true');
select pg_temp.assert_fails(
  'Signup with duplicate email (different case)',
  $$insert into public.profiles (id, full_name, email, phone, role) values ('tenant_dup_email', 'Dup Email', 'TENANT.1@EXAMPLE.COM', '9820044444', 'tenant')$$
);

-- Role update privilege revoked
select pg_temp.set_claims('tenant_1', 'authenticated', 'tenant.1@example.com', 'true');
select pg_temp.assert_fails(
  'Client UPDATE on profiles blocked',
  $$update public.profiles set role = 'landlord' where id = 'tenant_1'$$,
  '42501'
);

reset role;

-- ---------------------------------------------------------------------------
-- TEST 2: Public account enumeration RPC removed
-- ---------------------------------------------------------------------------
set role anon;
select pg_temp.assert_fails(
  'check_registration_allowed removed for anon',
  $$select * from public.check_registration_allowed('owner.a@example.com', '9820011111')$$,
  '42883'
);
select pg_temp.assert_fails(
  'anon cannot call get_tenant_flag_counts',
  $$select * from public.get_tenant_flag_counts()$$,
  '42501'
);
select pg_temp.assert_fails(
  'anon cannot read banned_identifiers',
  $$select * from public.banned_identifiers$$,
  '42501'
);
select pg_temp.assert_fails(
  'anon cannot read moderation_queue',
  $$select * from public.moderation_queue$$,
  '42501'
);
reset role;

-- ---------------------------------------------------------------------------
-- TEST 3: Owners publish listings & private contacts; tampering blocked
-- ---------------------------------------------------------------------------
set role authenticated;
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
insert into public.properties (
  owner_id, owner_name, title, locality, pincode, bhk, area_sqft, furnishing,
  rent, deposit, maintenance, available_from, photo_url, description,
  rule_family, rule_working_professionals, rule_bachelors, rule_pets, rule_veg_only,
  verified_owner
) values (
  'owner_a', 'Fake Owner Name', 'Sunny 2 BHK Alpha Park', 'Indiranagar', '560038', '2 BHK', 900, 'Semi-Furnished',
  35000, 100000, 2500, 'Immediate', 'https://images.example.com/a.jpg',
  'Bright corner 2 BHK flat with balcony and covered parking near metro.',
  true, true, false, false, false,
  true
);

do $$
declare
  v_prop uuid;
  v_ver boolean;
  v_name text;
begin
  select id, verified_owner, owner_name into v_prop, v_ver, v_name
  from public.properties where title = 'Sunny 2 BHK Alpha Park';
  if v_ver is true then
    raise exception '[FAIL] Owner self-set verified_owner=true on INSERT!';
  end if;
  if v_name <> 'Owner Alpha' then
    raise exception '[FAIL] Owner spoofed owner_name on INSERT: got %', v_name;
  end if;
  insert into public.property_contacts (property_id, owner_id, owner_email, owner_phone)
  values (v_prop, 'owner_a', 'spoof@example.com', '+91 98200 11111');
  perform set_config('o2t.prop_a', v_prop::text, false);
  raise notice '[PASS] Owner A published Flat A with verified_owner forced false and real owner_name';
end $$;

-- Owner A cannot set verified_owner=true on UPDATE
select pg_temp.assert_fails(
  'Owner A cannot update verified_owner column',
  format($$update public.properties set verified_owner = true where id = %L$$, current_setting('o2t.prop_a')),
  '42501'
);

-- Owner A cannot update owner_id on UPDATE
select pg_temp.assert_fails(
  'Owner A cannot update owner_id column',
  format($$update public.properties set owner_id = 'owner_b' where id = %L$$, current_setting('o2t.prop_a')),
  '42501'
);

-- Owner A CAN update allowed owner_phone on property_contacts
update public.property_contacts set owner_phone = '+91 98200 99999'
where property_id = current_setting('o2t.prop_a')::uuid;

-- Owner A cannot update owner_email on property_contacts
select pg_temp.assert_fails(
  'Owner A cannot update owner_email on property_contacts',
  format($$update public.property_contacts set owner_email = 'evil@example.com' where property_id = %L$$, current_setting('o2t.prop_a')),
  '42501'
);

-- Owner B publishes Flat B
select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
insert into public.properties (
  owner_id, owner_name, title, locality, pincode, bhk, area_sqft, furnishing,
  rent, deposit, maintenance, available_from, photo_url, description,
  rule_family, rule_working_professionals, rule_bachelors
) values (
  'owner_b', 'Owner Beta', 'Quiet 1 BHK Beta Towers', 'Koramangala', '560034', '1 BHK', 520, 'Fully Furnished',
  24000, 80000, 1800, 'Immediate', 'https://images.example.com/b.jpg',
  'Well maintained furnished 1 BHK in gated residential complex with security.',
  true, true, true
);
do $$
declare v_prop uuid;
begin
  select id into v_prop from public.properties where title = 'Quiet 1 BHK Beta Towers';
  insert into public.property_contacts (property_id, owner_id, owner_email, owner_phone)
  values (v_prop, 'owner_b', 'owner.b@example.com', '9820022222');
  perform set_config('o2t.prop_b', v_prop::text, false);
end $$;

-- Owner A cannot attach contact to Owner B's listing
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
select pg_temp.assert_fails(
  'Owner A cannot insert contact for Owner B property',
  format($$insert into public.property_contacts (property_id, owner_id, owner_email, owner_phone) values (%L, 'owner_a', 'owner.a@example.com', '9820011111')$$, current_setting('o2t.prop_b'))
);
reset role;

-- ---------------------------------------------------------------------------
-- TEST 4: Tenant visit request + owner notification trigger + CRITICAL LEAK FIX
-- ---------------------------------------------------------------------------
set role authenticated;
select pg_temp.set_claims('tenant_1', 'authenticated', 'tenant.1@example.com', 'true');

-- Bachelor cannot request family/working-only Flat A
select pg_temp.assert_fails(
  'Bachelor blocked from family-only Flat A',
  format($$insert into public.visit_requests (property_id, owner_id, tenant_id, tenant_name, tenant_email, timeline, occupant_profile, visit_slot, budget_confirmed, intro_note)
           values (%L, 'owner_a', 'tenant_1', 'T1', 't@e.com', 'Immediate', 'Bachelors', 'Weekend Morning', true, 'Hi I am a bachelor looking to move in this weekend.')$$, current_setting('o2t.prop_a'))
);

-- Tenant 1 sends legitimate request to Owner A for Flat A
insert into public.visit_requests (
  property_id, owner_id, tenant_id, tenant_name, tenant_email,
  timeline, occupant_profile, visit_slot, budget_confirmed, intro_note, status
) values (
  current_setting('o2t.prop_a')::uuid, 'owner_b', 'tenant_1', 'Fake Name', 'fake@example.com',
  'Next 30 days', 'Working Professionals', 'Weekend Morning', true,
  'Hi, my spouse and I work nearby and want a quiet long term lease.', 'Accepted'
);

do $$
declare
  v_req uuid;
  v_status text;
  v_owner text;
  v_contact_cnt int;
begin
  select id, status, owner_id into v_req, v_status, v_owner
  from public.visit_requests where property_id = current_setting('o2t.prop_a')::uuid;
  if v_status <> 'Pending' or v_owner <> 'owner_a' then
    raise exception '[FAIL] visit_request insert failed to force Pending/owner_a: status=%, owner=%', v_status, v_owner;
  end if;
  -- Before acceptance, Tenant 1 must see 0 rows in property_contacts
  select count(*) into v_contact_cnt from public.property_contacts where property_id = current_setting('o2t.prop_a')::uuid;
  if v_contact_cnt <> 0 then
    raise exception '[FAIL] Tenant read private contact before acceptance!';
  end if;
  perform set_config('o2t.req_1', v_req::text, false);
  raise notice '[PASS] Tenant 1 request forced to Pending/owner_a; private contact stays hidden';
end $$;

-- CRITICAL: Direct fake notification insert must fail for Tenant 1
select pg_temp.assert_fails(
  'Tenant 1 blocked from inserting fake notification',
  $$insert into public.notifications (recipient_id, recipient_email, subject, body) values ('owner_b', 'owner.b@example.com', 'Account Suspended', 'Pay here')$$,
  '42501'
);

-- CRITICAL ATTACK 1: Owner A tries to hijack visit_request to steal Owner B's contact
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
select pg_temp.assert_fails(
  'Owner A hijack via UPDATE property_id/tenant_id blocked by column privilege',
  format($$update public.visit_requests set property_id = %L, tenant_id = 'owner_a', status = 'Accepted' where id = %L$$,
         current_setting('o2t.prop_b'), current_setting('o2t.req_1')),
  '42501'
);

-- Verify Owner A received server-generated notification on visit_request INSERT
do $$
declare v_cnt int;
begin
  select count(*) into v_cnt from public.notifications where recipient_id = 'owner_a' and subject like 'New Visit Request:%';
  if v_cnt <> 1 then
    raise exception '[FAIL] Owner A did not receive server-generated visit request notification (count=%)', v_cnt;
  end if;
  select count(*) into v_cnt from public.property_contacts where property_id = current_setting('o2t.prop_b')::uuid;
  if v_cnt <> 0 then
    raise exception '[FAIL] Owner A leaked Owner B private contact!';
  end if;
  raise notice '[PASS] Owner A received new-request notification and sees 0 rows of Owner B contact';
end $$;

-- Owner A direct fake notification insert must also fail
select pg_temp.assert_fails(
  'Owner A blocked from inserting fake notification',
  $$insert into public.notifications (recipient_id, recipient_email, subject, body) values ('tenant_1', 'tenant.1@example.com', 'Fake', 'Phishing link')$$,
  '42501'
);

reset role;

-- DEFENSE-IN-DEPTH CHECK: Even if table-level UPDATE were accidentally granted, trigger MUST block hijack
grant update on public.visit_requests to authenticated;
set role authenticated;
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
select pg_temp.assert_fails(
  'Owner A hijack STILL blocked by guard_visit_request_update trigger (defense in depth)',
  format($$update public.visit_requests set property_id = %L, tenant_id = 'owner_a', status = 'Accepted' where id = %L$$,
         current_setting('o2t.prop_b'), current_setting('o2t.req_1'))
);
reset role;
revoke update on public.visit_requests from authenticated;
grant update (status) on public.visit_requests to authenticated;

-- Legitimate Owner B cannot accept Owner A's request
set role authenticated;
select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
update public.visit_requests set status = 'Accepted' where id = current_setting('o2t.req_1')::uuid;
-- Tenant 1 cannot self-accept
select pg_temp.set_claims('tenant_1', 'authenticated', 'tenant.1@example.com', 'true');
update public.visit_requests set status = 'Accepted' where id = current_setting('o2t.req_1')::uuid;
do $$
declare v_status text;
begin
  select status into v_status from public.visit_requests where id = current_setting('o2t.req_1')::uuid;
  if v_status <> 'Pending' then
    raise exception '[FAIL] Unauthorized user changed visit_request status to %', v_status;
  end if;
  raise notice '[PASS] Neither Owner B nor Tenant 1 could accept Owner A request';
end $$;

-- Legitimate Owner A accepts request -> unlocks contact & triggers tenant notification
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
update public.visit_requests set status = 'Accepted' where id = current_setting('o2t.req_1')::uuid;

-- Re-changing finalized request is blocked
select pg_temp.assert_fails(
  'Finalized visit_request cannot be changed back to Declined',
  format($$update public.visit_requests set status = 'Declined' where id = %L$$, current_setting('o2t.req_1'))
);

-- Tenant 1 now reads Owner A's private contact AND sees server-generated acceptance notification
select pg_temp.set_claims('tenant_1', 'authenticated', 'tenant.1@example.com', 'true');
do $$
declare
  v_phone text;
  v_notif_cnt int;
  v_leak_b int;
begin
  select owner_phone into v_phone from public.property_contacts where property_id = current_setting('o2t.prop_a')::uuid;
  if v_phone <> '9820099999' then
    raise exception '[FAIL] Accepted tenant could not read Owner A contact (got %)', v_phone;
  end if;
  select count(*) into v_leak_b from public.property_contacts where property_id = current_setting('o2t.prop_b')::uuid;
  if v_leak_b <> 0 then
    raise exception '[FAIL] Tenant 1 leaked Owner B contact!';
  end if;
  select count(*) into v_notif_cnt from public.notifications where recipient_id = 'tenant_1' and subject like 'Visit Request Accepted:%';
  if v_notif_cnt <> 1 then
    raise exception '[FAIL] Tenant 1 did not receive acceptance notification (count=%)', v_notif_cnt;
  end if;
  raise notice '[PASS] Accepted tenant unlocked Flat A contact only and received notification';
end $$;
reset role;

-- ---------------------------------------------------------------------------
-- TEST 5: Tenant flag requires prior visit request
-- ---------------------------------------------------------------------------
set role authenticated;
select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
select pg_temp.assert_fails(
  'Owner B (no prior request) blocked from flagging Tenant 1',
  $$insert into public.tenant_flags (tenant_id, reporter_id, reporter_email, reason, note) values ('tenant_1', 'owner_b', 'owner.b@example.com', 'Fake or spam inquiry', 'Random flag attempt')$$
);

select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
insert into public.tenant_flags (tenant_id, reporter_id, reporter_email, reason, note)
values ('tenant_1', 'owner_a', 'spoof@example.com', 'Fake or spam inquiry', 'Legitimate owner report after request');

do $$
declare v_cnt bigint;
begin
  select flag_count into v_cnt from public.get_tenant_flag_counts() where tenant_id = 'tenant_1';
  if coalesce(v_cnt, 0) <> 1 then
    raise exception '[FAIL] Owner A expected tenant flag count 1, got %', v_cnt;
  end if;
  raise notice '[PASS] Owner A flagged Tenant 1 after real request; Owner B was blocked';
end $$;
reset role;

-- ---------------------------------------------------------------------------
-- TEST 6: 21 throwaway tenant accounts do NOT delete or ban Owner B (queues review)
-- ---------------------------------------------------------------------------
do $$
declare i int;
begin
  for i in 1..21 loop
    perform set_config('request.jwt.claims', jsonb_build_object(
      'sub', 'spammer_' || i,
      'role', 'authenticated',
      'email', 'spammer' || i || '@example.com',
      'email_verified', 'true'
    )::text, false);
    insert into public.profiles (id, full_name, email, phone, role)
    values ('spammer_' || i, 'Spammer ' || i, 'spammer' || i || '@example.com', '9700000' || lpad(i::text, 3, '0'), 'tenant');
    insert into public.listing_flags (property_id, reporter_id, reporter_email, reason, note)
    values (current_setting('o2t.prop_b')::uuid, 'spammer_' || i, 'spammer' || i || '@example.com', 'Broker / Agent has listed this flat', 'Coordinated flag test');
  end loop;
end $$;

do $$
declare
  v_owner_exists boolean;
  v_prop_exists boolean;
  v_mq_status text;
  v_mq_count bigint;
  v_ban_count int;
begin
  select exists (select 1 from public.profiles where id = 'owner_b') into v_owner_exists;
  select exists (select 1 from public.properties where id = current_setting('o2t.prop_b')::uuid) into v_prop_exists;
  select status, flag_count into v_mq_status, v_mq_count
    from public.moderation_queue where target_type = 'property' and target_id = current_setting('o2t.prop_b');
  select count(*) into v_ban_count from public.banned_identifiers;
  if not v_owner_exists or not v_prop_exists then
    raise exception '[FAIL] 21 flags deleted Owner B or Flat B!';
  end if;
  if v_mq_status <> 'open' or v_mq_count <> 21 then
    raise exception '[FAIL] Expected open moderation_queue row with count 21, got status=%, count=%', v_mq_status, v_mq_count;
  end if;
  if v_ban_count <> 0 then
    raise exception '[FAIL] 21 flags auto-banned someone (banned_identifiers count=%)!', v_ban_count;
  end if;
  raise notice '[PASS] 21 flags queued manual moderation review without deleting or banning Owner B';
end $$;

-- Owner B CANNOT delete own profile or listing while open moderation review exists
set role authenticated;
select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
select pg_temp.assert_fails(
  'Owner B blocked from self-deleting profile while moderation review is open',
  $$delete from public.profiles where id = 'owner_b'$$
);
select pg_temp.assert_fails(
  'Owner B blocked from deleting flagged listing while moderation review is open',
  format($$delete from public.properties where id = %L$$, current_setting('o2t.prop_b'))
);
reset role;

-- ---------------------------------------------------------------------------
-- TEST 7: Occupied hides listing from public/tenants WITHOUT deleting rows or flags
-- ---------------------------------------------------------------------------
set role authenticated;
select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
update public.properties set status = 'Occupied' where id = current_setting('o2t.prop_b')::uuid;
reset role;

set role anon;
select pg_temp.set_claims(null, 'anon', null, null);
do $$
declare v_cnt int;
begin
  select count(*) into v_cnt from public.properties where id = current_setting('o2t.prop_b')::uuid;
  if v_cnt <> 0 then
    raise exception '[FAIL] Anon can still see Occupied Flat B!';
  end if;
  raise notice '[PASS] Occupied Flat B hidden from anon';
end $$;
reset role;

set role authenticated;
select pg_temp.set_claims('tenant_1', 'authenticated', 'tenant.1@example.com', 'true');
select pg_temp.assert_fails(
  'Tenant cannot request Occupied Flat B',
  format($$insert into public.visit_requests (property_id, owner_id, tenant_id, tenant_name, tenant_email, timeline, occupant_profile, visit_slot, budget_confirmed, intro_note)
           values (%L, 'owner_b', 'tenant_1', 'T1', 't@e.com', 'Immediate', 'Family', 'Weekend Morning', true, 'Requesting occupied flat should fail cleanly.')$$, current_setting('o2t.prop_b'))
);
reset role;

do $$
declare v_flags int;
begin
  select count(*) into v_flags from public.listing_flags where property_id = current_setting('o2t.prop_b')::uuid;
  if v_flags <> 21 then
    raise exception '[FAIL] Marking Occupied wiped listing_flags (got %)!', v_flags;
  end if;
  raise notice '[PASS] Marking Occupied preserved DB row and all 21 listing_flags';
end $$;

-- Uncheck Occupied -> back to Available with flags intact
set role authenticated;
select pg_temp.set_claims('owner_b', 'authenticated', 'owner.b@example.com', 'true');
update public.properties set status = 'Available' where id = current_setting('o2t.prop_b')::uuid;
reset role;

set role anon;
select pg_temp.set_claims(null, 'anon', null, null);
do $$
declare v_cnt int; v_fc bigint;
begin
  select count(*) into v_cnt from public.properties where id = current_setting('o2t.prop_b')::uuid;
  select flag_count into v_fc from public.get_property_flag_counts() where property_id = current_setting('o2t.prop_b')::uuid;
  if v_cnt <> 1 or v_fc <> 21 then
    raise exception '[FAIL] Re-enabling Flat B failed: visible=%, flag_count=%', v_cnt, v_fc;
  end if;
  raise notice '[PASS] Re-opening Flat B made it visible again with all 21 flags intact';
end $$;
reset role;

-- ---------------------------------------------------------------------------
-- TEST 8: Admin ban blocks re-registration even with spoofed body email
-- ---------------------------------------------------------------------------
set role authenticated;
select pg_temp.set_claims('owner_a', 'authenticated', 'owner.a@example.com', 'true');
select pg_temp.assert_fails(
  'Non-admin cannot call admin_ban_and_remove_user',
  $$select public.admin_ban_and_remove_user('owner_b', 'Unauthorized call')$$,
  '42501'
);
reset role;

-- Admin bans owner_b
select public.admin_ban_and_remove_user('owner_b', 'Confirmed broker spam');

-- Banned user attempts re-registration using same Clerk verified email + spoofed body email
set role authenticated;
select pg_temp.set_claims('owner_b_new', 'authenticated', 'owner.b@example.com', 'true');
select pg_temp.assert_fails(
  'Banned email cannot bypass ban via spoofed body email',
  $$insert into public.profiles (id, full_name, email, phone, role) values ('owner_b_new', 'Rebrand', 'brand.new.fake@example.com', '9820088888', 'landlord')$$
);

-- Banned phone cannot re-register even with new verified email
select pg_temp.set_claims('owner_b_new2', 'authenticated', 'new.owner@example.com', 'true');
select pg_temp.assert_fails(
  'Banned phone cannot re-register with new email',
  $$insert into public.profiles (id, full_name, email, phone, role) values ('owner_b_new2', 'Rebrand 2', 'new.owner@example.com', '+91 98200 22222', 'landlord')$$
);

-- Unflagged tenant CAN self-delete own account & data
select pg_temp.set_claims('spammer_1', 'authenticated', 'spammer1@example.com', 'true');
delete from public.profiles where id = 'spammer_1';
reset role;

do $$
begin
  if exists (select 1 from public.profiles where id = 'spammer_1') then
    raise exception '[FAIL] Clean user self-delete failed!';
  end if;
  raise notice '[PASS] Clean user self-deleted own profile; banned email/phone blocked even with spoofed body';
end $$;

-- ---------------------------------------------------------------------------
-- TEST 9: Storage bucket limits enforced
-- ---------------------------------------------------------------------------
do $$
declare
  v_limit bigint;
  v_mimes text[];
begin
  select file_size_limit, allowed_mime_types into v_limit, v_mimes
  from storage.buckets where id = 'property-photos';
  if v_limit <> 2097152 then
    raise exception '[FAIL] Storage file_size_limit expected 2097152, got %', v_limit;
  end if;
  if not ('image/jpeg' = any(v_mimes) and 'image/png' = any(v_mimes) and 'image/webp' = any(v_mimes)) or array_length(v_mimes, 1) <> 3 then
    raise exception '[FAIL] Storage allowed_mime_types unexpected: %', v_mimes;
  end if;
  raise notice '[PASS] Storage bucket enforces 2 MB limit and JPG/PNG/WebP MIME allowlist';
end $$;

-- ---------------------------------------------------------------------------
-- TEST 10: No unexpected privilege grants remain on notifications/visit_requests
-- ---------------------------------------------------------------------------
do $$
begin
  if has_table_privilege('authenticated', 'public.notifications', 'INSERT')
     or has_table_privilege('anon', 'public.notifications', 'INSERT')
     or has_table_privilege('authenticated', 'public.visit_requests', 'UPDATE')
     or not has_column_privilege('authenticated', 'public.visit_requests', 'status', 'UPDATE')
     or has_column_privilege('authenticated', 'public.visit_requests', 'property_id', 'UPDATE')
     or has_column_privilege('authenticated', 'public.visit_requests', 'tenant_id', 'UPDATE')
     or has_column_privilege('authenticated', 'public.properties', 'verified_owner', 'UPDATE')
     or has_table_privilege('authenticated', 'public.banned_identifiers', 'SELECT')
     or has_table_privilege('authenticated', 'public.moderation_queue', 'SELECT')
  then
    raise exception '[FAIL] Unexpected table/column privilege grant detected!';
  end if;
  raise notice '[PASS] Privilege matrix audit clean — ALL SECURITY TESTS PASSED!';
end $$;
