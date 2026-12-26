# Owner2Tenant

Zero-brokerage direct owner-to-tenant residential rental website for Mumbai.

## Key Features
- **₹0 Brokerage discovery:** Search by Mumbai pincode, BHK, occupant profile, keyword, and real feature filters (`Near Metro`, `Newly Renovated`, `Pet Friendly`, `Gated Society`, `Ready to Move`, `Bachelors OK`, `Pure Veg`).
- **Privacy by default:** Owner phone numbers and emails are never shown publicly. They unlock only after the landlord accepts a structured Visit Request.
- **Strict role isolation:** Separate single-role accounts (`Tenant` and `Landlord`) with scoped inbox, listings, KPIs, and notifications.
- **Real data only:** Starts completely empty with zero seeded listings or demo accounts.
- **Hardened client code:** XSS escaping (`escapeHtml`), URL sanitization, photo upload validation (JPG/PNG/WebP up to 2 MB), occupant profile enforcement, occupied-flat lock, and spam masking (`Closed` to tenants while blocking re-requests).
- **Supabase-ready backend:** Full Postgres schema with Row Level Security in `supabase/schema.sql`.

## Connect Your Live Supabase Project
1. Create a free project at [supabase.com](https://supabase.com).
2. Run [`supabase/schema.sql`](supabase/schema.sql) in **SQL Editor**.
3. Copy your **Project URL** (`Project Settings → Data API`) and **Publishable / `anon` key** (`Project Settings → API Keys`) into [`supabase-config.js`](supabase-config.js).
   - Never place your `secret` / `service_role` key in frontend code.
4. Commit and push `supabase-config.js` to `main` so your hosted site automatically switches to live Supabase mode.
5. Add your live HTTPS URL in **Supabase → Authentication → URL Configuration → Site URL** and **Redirect URLs**.
