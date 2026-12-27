# Owner2Tenant

Zero-brokerage, direct owner-to-tenant residential rental marketplace built with static HTML/CSS/JS, **Clerk Core 3** (`@clerk/clerk-js@6`) for email-verified authentication, and **Supabase** (PostgreSQL + RLS + Storage) via Third-Party Auth.

## Key Security & Architecture Properties

- **Owner contact privacy:** Phone numbers and emails are stored in `public.property_contacts`, separate from public listings, and are only readable by the owner or a tenant with an `Accepted` visit request (triple-checked against `properties.owner_id`).
- **Column-locked writes:** Client privileges are revoked by default and granted strictly per column. On `public.visit_requests`, owners may **only** update `status` (`Pending -> Accepted | Declined | Spam`), reinforced by the `guard_visit_request_update()` trigger.
- **JWT-verified identity & bans:** `public.profiles` derives `id` and `email` strictly from signed Clerk JWT claims (`sub`, `email`, `email_verified = true`), never from browser request bodies.
- **Server-generated notifications:** Clients cannot insert into `public.notifications`. In-app alerts are created exclusively by `SECURITY DEFINER` triggers on `visit_requests` insert and accept/decline updates.
- **Manual moderation queue:** More than 20 unique flags queue a row in `public.moderation_queue` for manual review instead of auto-deleting or auto-banning users. Tenant flags require a prior `visit_request` to the reporting owner.
- **Non-destructive Occupied status:** Checking **Occupied** sets `properties.status = 'Occupied'`, hiding the listing from public/tenant search via RLS while preserving the row, requests, and flags across all devices.
- **No public account enumeration:** The legacy `check_registration_allowed` RPC has been removed.
- **Server-side pagination:** Public search/filter/sort queries use `.range()` (`PAGE_SIZE = 24`) with `{ count: 'exact' }` so listings do not hit Supabase's 1,000-row cap.
- **Storage limits:** `property-photos` enforces a `2 MB` size limit and `image/jpeg`, `image/png`, `image/webp` allowlist at both bucket and RLS policy level.
- **Self-service data deletion:** Signed-in users can delete their Owner2Tenant profile and cascading records, including uploaded photos, from **Notifications → Delete Account** (blocked while an open moderation review exists).

## Setup Guide (Clerk Core 3 + Supabase)

> **Important:** Do **not** run `supabase/schema.sql` for Clerk setups — that file is legacy Supabase Auth (UUID-only).

### 1. Configure Clerk
1. Create a Clerk application (**Email address** verification code enabled; **First/Last name** optional).
2. Enable **Clerk Dashboard → Integrations → Supabase** (adds `role = "authenticated"` to session tokens).
3. Go to **Clerk Dashboard → Sessions → Customize session token** and add:
   ```json
   {
     "email": "{{user.primary_email_address}}",
     "email_verified": "{{user.email_verified}}"
   }
   ```
   Without these claims, profile creation is rejected by the database trigger.

### 2. Configure Supabase
1. Go to **Supabase Dashboard → Authentication → Sign In / Providers → Third-Party Auth → Add provider → Clerk** and paste your Clerk domain (e.g., `your-app.clerk.accounts.dev` for dev, or your custom production Clerk domain).
2. In **Supabase Dashboard → SQL Editor**:
   - **Fresh database:** run [`supabase/switch_to_clerk_auth.sql`](supabase/switch_to_clerk_auth.sql).
   - **Existing live Clerk database (keep data):** first run the forensic query at the top of [`supabase/patch_security_hardening.sql`](supabase/patch_security_hardening.sql), then run the full patch file.

### 3. Configure Frontend Keys
Both files contain **public publishable keys only** — never put `sk_...`, `sb_secret_...`, or `service_role` keys in this repo:
- `supabase-config.js` — `url` (base project URL, no `/rest/v1/`) and `anonKey` (`sb_publishable_...`).
- `clerk-config.js` — `publishableKey` and `frontendApiUrl`.
- `index.html` — update the `<script data-clerk-publishable-key="..." src=".../npm/@clerk/clerk-js@6/dist/clerk.browser.js">` tag to match your Clerk instance.

### 4. Manual Moderation (Admin Only)
To review queued accounts/listings (`> 20` unique flags), run SQL in **Supabase SQL Editor**:
```sql
select * from public.moderation_queue where status = 'open' order by updated_at desc;
```
To ban and remove a confirmed offender (stores SHA-256 hashes of email/phone in `banned_identifiers`):
```sql
select public.admin_ban_and_remove_user('user_clerk_id_here', 'Confirmed broker spam');
```
`admin_ban_and_remove_user` is revoked from `public`, `anon`, and `authenticated`. It does not remove uploaded photos: delete the user's folder in **Supabase Dashboard → Storage → property-photos** as well.

## Running the Automated Security Test Suite

[`tests/security_test.sql`](tests/security_test.sql) runs 30+ privilege and attack regression assertions (owner contact hijack, spoofed JWT/email, fake notifications, 21-flag abuse, Occupied flag persistence, banned re-signup bypass, storage limits, and privilege matrix checks) against a throwaway local PostgreSQL 16 container with Supabase `auth`/`storage` stubs.

```bash
docker run --rm -d --name o2t-pg-test -e POSTGRES_PASSWORD=test -e POSTGRES_DB=o2t postgres:16
# Wait a few seconds for Postgres to start, then load each file in order:
for f in tests/supabase_stub.sql supabase/switch_to_clerk_auth.sql tests/security_test.sql; do
  docker exec -i o2t-pg-test psql -v ON_ERROR_STOP=1 -U postgres -d o2t < "$f" || break
done
docker rm -f o2t-pg-test
```

## Production Launch Checklist

Before opening Owner2Tenant to real public users:
- [ ] Switch Clerk from development keys (`pk_test_...`) to a **Production instance (`pk_live_...`)** with your custom domain and DNS records; update `clerk-config.js`, `index.html`, and Supabase Third-Party Auth domain.
- [ ] Add the custom session token claims (`email` and `email_verified`) in Clerk Production.
- [ ] Run `supabase/patch_security_hardening.sql` (or `switch_to_clerk_auth.sql` on a fresh prod DB) and confirm no unexpected rows from the forensic check.
- [ ] Verify automated **outbound email notifications** (currently notifications are **in-app only**; sending real emails requires a Supabase Edge Function + Database Webhook + Resend/SMTP API key).
- [ ] Connect external **error monitoring** (e.g., Sentry) if desired — `app.js` currently logs sanitized errors to the browser console only.
- [ ] Have a legal advisor review the draft **Privacy Policy** and **Terms** modals for compliance with **India's Digital Personal Data Protection (DPDP) Act, 2023**.
- [ ] Check Supabase Storage / DB backups and consider Cloudflare Turnstile or Clerk Protect thresholds for anti-bot protection.
