/* ==========================================================================
   Owner2Tenant — Application Logic (Zero Fake Data + Supabase Ready)
   - Starts completely empty: displays only homes actually listed by landlords
   - Auto-connects to Supabase when supabase-config.js has URL + anonKey
   - Fixes landlord refresh redirect, Spam masking/blocking & profile rules
   - Strict XSS escaping, URL sanitization & SHA-256 demo fallback auth
   ========================================================================== */

'use strict';

// Bumped to v3 so previously cached fake/demo browser data never appears
const KEYS = {
  LISTINGS: 'o2t_listings_v3',
  CONTACTS: 'o2t_contacts_v3',
  USER: 'o2t_user_v3',
  ACCOUNTS: 'o2t_accounts_v3',
  REQUESTS: 'o2t_requests_v3',
  EMAILS: 'o2t_emails_v3',
  FLAGS: 'o2t_flags_v3',
  TENANT_FLAGS: 'o2t_tenant_flags_v3',
  BANNED: 'o2t_banned_v3',
};

const REVIEW_FLAG_THRESHOLD = 20;
const PAGE_SIZE = 24;
const PHOTO_BUCKET = 'property-photos';
const MAX_PHOTO_BYTES = 2 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/png', 'image/webp']);

// Lightweight client-side error logging (safe: never logs passwords, tokens, or form bodies)
function reportClientError(kind, err) {
  const message = String(err?.message || err || 'Unknown client error').slice(0, 240);
  console.error(`[Owner2Tenant:${kind}]`, message);
}
window.addEventListener('error', (event) => {
  reportClientError('error', event?.error?.message || event?.message);
});
window.addEventListener('unhandledrejection', (event) => {
  reportClientError('promise', event?.reason?.message || event?.reason);
});

const CATEGORIES = [
  { id: 'ALL', label: 'All Homes', icon: '🏠' },
  { id: 'PETS', label: 'Pet Friendly', icon: '🐾' },
  { id: 'RENOVATED', label: 'Newly Renovated', icon: '✨' },
  { id: 'METRO', label: 'Near Metro', icon: '🚇' },
  { id: 'IMMEDIATE', label: 'Ready to Move', icon: '⚡' },
  { id: 'GATED', label: 'Gated Society', icon: '🛡️' },
  { id: 'BACHELORS', label: 'Bachelors OK', icon: '🔑' },
  { id: 'VEG', label: 'Pure Veg', icon: '🌿' },
];

// ==========================================================================
// Clerk + Supabase Client Initialization (Third-Party Auth)
// ==========================================================================

const supaCfg = window.O2T_SUPABASE_CONFIG || {};
const clerkCfg = window.O2T_CLERK_CONFIG || {};

const isClerkConfigured = Boolean(
  clerkCfg.publishableKey &&
  typeof clerkCfg.publishableKey === 'string' &&
  clerkCfg.publishableKey.startsWith('pk_')
);

let clerkInstance = null;
let clerkInitPromise = null;
let pendingClerkVerify = null;
let lastProfileSyncError = '';
let profileNeedsPhone = false; // signed in to Clerk, but the profile was rejected for its phone number
let replacementPhone = '';
let pendingPasswordReset = null;
let clerkMinPasswordLength = 8;
let clerkFallbackActive = false;
let clerkListenerAttached = false;

function splitFullName(fullName) {
  const parts = String(fullName || '').trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return {};
  if (parts.length === 1) return { firstName: parts[0] };
  return { firstName: parts[0], lastName: parts.slice(1).join(' ') };
}

function syncClerkPasswordHint(clerk) {
  const envMin = Number(
    clerk?.__internal_environment?.userSettings?.passwordSettings?.minLength ||
    clerk?.__unstable__environment?.userSettings?.passwordSettings?.minLength ||
    0
  );
  if (envMin > 0) {
    clerkMinPasswordLength = envMin;
    ['pw-min-hint', 'reset-pw-hint'].forEach((id) => {
      const hint = document.getElementById(id);
      if (hint) hint.textContent = `(min ${envMin} chars)`;
    });
  }
}

function ensureClerkLoaded() {
  if (!isClerkConfigured) return Promise.resolve(null);
  if (clerkInstance && clerkInstance.loaded) return Promise.resolve(clerkInstance);
  if (clerkInitPromise) return clerkInitPromise;

  clerkInitPromise = new Promise((resolve) => {
    const start = Date.now();
    const check = async () => {
      if (window.Clerk) {
        try {
          if (!window.Clerk.loaded) {
            await window.Clerk.load();
          }
          clerkInstance = window.Clerk;
          syncClerkPasswordHint(clerkInstance);
          if (!clerkListenerAttached && typeof clerkInstance.addListener === 'function') {
            clerkListenerAttached = true;
            clerkInstance.addListener(({ session }) => {
              if (clerkFallbackActive && session && !currentUser) {
                clerkFallbackActive = false;
                const role = pendingClerkVerify?.role || authContextRole || 'tenant';
                finishAuthenticatedFlow(role);
              }
            });
          }
          resolve(clerkInstance);
        } catch (err) {
          console.error('Clerk load failed:', err);
          resolve(null);
        }
        return;
      }
      if (Date.now() - start > 12000) {
        console.error('Clerk JS script did not finish loading in time.');
        resolve(null);
        return;
      }
      setTimeout(check, 100);
    };
    check();
  });

  return clerkInitPromise;
}

// Without a callback Clerk reloads the page to "/" after signing out, which discards
// any message or sign-in dialog the app is about to show.
async function signOutClerk() {
  if (clerkInstance) await clerkInstance.signOut(() => {});
}

const isSupabaseConfigured = Boolean(
  supaCfg.url &&
  supaCfg.anonKey &&
  typeof supaCfg.url === 'string' &&
  supaCfg.url.startsWith('https://') &&
  window.supabase &&
  typeof window.supabase.createClient === 'function'
);

const supa = isSupabaseConfigured
  ? window.supabase.createClient(
      supaCfg.url,
      supaCfg.anonKey,
      isClerkConfigured
        ? {
            accessToken: async () => {
              try {
                const clerk = clerkInstance || (await ensureClerkLoaded());
                if (!clerk || !clerk.session) return null;
                return (await clerk.session.getToken()) ?? null;
              } catch {
                return null;
              }
            },
          }
        : undefined
    )
  : null;

// Browser-only demo storage is for local development without Supabase keys.
// Anywhere else a missing backend must fail visibly, never pretend to save data.
const isLocalHost = ['localhost', '127.0.0.1', '[::1]', ''].includes(window.location.hostname);
const localDemo = !supa && !supaCfg.url && isLocalHost;
const backendUnavailable = !supa && !localDemo;
const BACKEND_UNAVAILABLE_MESSAGE =
  'We could not connect to Owner2Tenant. Check your connection, turn off any script blocker for this site, then refresh the page.';

// ==========================================================================
// Security & Utility Helpers
// ==========================================================================

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function normalizeEmail(email) {
  return String(email ?? '').trim().toLowerCase();
}

function normalizePhone(phone) {
  const digits = String(phone ?? '').replace(/\D/g, '');
  if (digits.length === 12 && digits.startsWith('91')) return digits.slice(-10);
  if (digits.length === 11 && digits.startsWith('0')) return digits.slice(-10);
  return digits;
}

async function hashIdentifier(value) {
  const str = String(value ?? '');
  if (window.crypto && window.crypto.subtle && window.TextEncoder) {
    const encoded = new TextEncoder().encode(str);
    const buffer = await window.crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(buffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return hashPassword(str);
}

function sanitizePhotoUrl(rawUrl) {
  const value = String(rawUrl ?? '').trim();
  if (!value) return '';
  if (/^data:image\/(jpeg|png|webp);base64,/i.test(value)) {
    return value;
  }
  try {
    const parsed = new URL(value, window.location.href);
    if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
      return value;
    }
  } catch {
    return '';
  }
  return '';
}

function formatINR(num) {
  return '₹' + Number(num || 0).toLocaleString('en-IN');
}

function formatTimeLabel(isoOrText) {
  if (!isoOrText) return 'Just now';
  const d = new Date(isoOrText);
  if (Number.isNaN(d.getTime())) return String(isoOrText);
  return d.toLocaleString('en-IN', {
    day: 'numeric',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function loadLocal(key, fallback) {
  if (!localDemo) return fallback;
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

function saveLocal(key, data) {
  if (!localDemo) return;
  try {
    localStorage.setItem(key, JSON.stringify(data));
  } catch {
    // Quota exceeded or restricted storage
  }
}

async function hashPassword(password) {
  const salted = `o2t_v3_salt::${password}`;
  if (window.crypto && window.crypto.subtle && window.TextEncoder) {
    const encoded = new TextEncoder().encode(salted);
    const buffer = await window.crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(buffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  let h1 = 0xdeadbeef ^ salted.length;
  let h2 = 0x41c6ce57 ^ salted.length;
  for (let i = 0; i < salted.length; i++) {
    const ch = salted.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return 'fb_' + (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
}

// Mask internal "Spam" status so reported tenants only ever see "Closed"
function tenantVisibleStatus(status) {
  return status === 'Spam' ? 'Closed' : status;
}

function isProfileAllowedForProperty(profile, property) {
  const rules = property?.rules || {};
  if (profile === 'Family') return Boolean(rules.family);
  if (profile === 'Working Professionals') return Boolean(rules.workingProfessionals ?? rules.bachelors);
  if (profile === 'Bachelors' || profile === 'Students') return Boolean(rules.bachelors);
  return false;
}

// ==========================================================================
// Application State (Always starts empty — zero seeded fake details)
// ==========================================================================

let listings = supa ? [] : loadLocal(KEYS.LISTINGS, []);
let ownerListings = [];
let contactsByProperty = supa ? {} : loadLocal(KEYS.CONTACTS, {});
let currentUser = supa ? null : loadLocal(KEYS.USER, null);
let accounts = supa ? [] : loadLocal(KEYS.ACCOUNTS, []);
let requests = supa ? [] : loadLocal(KEYS.REQUESTS, []);
let emailLogs = supa ? [] : loadLocal(KEYS.EMAILS, []);
let flags = supa ? [] : loadLocal(KEYS.FLAGS, []);
let flagCountsByProperty = {};
let tenantFlags = supa ? [] : loadLocal(KEYS.TENANT_FLAGS, []);
let tenantFlagCountsById = {};
let bannedIdentifiers = supa ? [] : loadLocal(KEYS.BANNED, []);

// Pagination state (server-side in Supabase)
let listingsOffset = 0;
let listingsTotalCount = 0;
let availableTotalCount = 0;
let hasMoreListings = false;
let isLoadingListings = false;
let searchDebounceTimer = null;
let listingsQuerySeq = 0;

let activeMode = 'tenant';
let authTab = 'signin';
let authContextRole = 'tenant';
let pendingSwitchRole = null;
let activeCategory = 'ALL';
let activeInboxFilter = 'ALL';
let selectedPropertyId = null;
let pendingPropertyId = null;
let flagPropertyId = null;
let flagTenantTarget = null;
let confirmCallback = null;
let uploadedPhotoDataUrl = '';
let uploadedPhotoFile = null;

// ==========================================================================
// Supabase Row Mappers & Data Sync (Paginated & Scoped)
// ==========================================================================

function mapPropertyRow(row) {
  return {
    id: row.id,
    ownerId: row.owner_id,
    title: row.title,
    locality: row.locality,
    pincode: row.pincode,
    bhk: row.bhk,
    areaSqft: row.area_sqft,
    furnishing: row.furnishing,
    rent: row.rent,
    deposit: row.deposit,
    maintenance: row.maintenance || 0,
    availableFrom: row.available_from || 'Immediate',
    photo: row.photo_url || '',
    rules: {
      family: Boolean(row.rule_family),
      workingProfessionals: Boolean(row.rule_working_professionals),
      bachelors: Boolean(row.rule_bachelors),
      pets: Boolean(row.rule_pets),
      vegOnly: Boolean(row.rule_veg_only),
    },
    features: {
      nearMetro: Boolean(row.feat_near_metro),
      newlyRenovated: Boolean(row.feat_newly_renovated),
      gatedSociety: Boolean(row.feat_gated_society),
    },
    description: row.description,
    ownerName: row.owner_name,
    status: row.status || 'Available',
    verifiedOwner: Boolean(row.verified_owner),
  };
}

function mapRequestRow(row, propertyMap) {
  const prop = propertyMap.get(row.property_id);
  return {
    id: row.id,
    propertyId: row.property_id,
    propertyTitle: prop ? prop.title : 'Listing',
    propertyLocality: prop ? `${prop.locality} (${prop.pincode})` : '',
    ownerName: prop?.ownerName || '',
    ownerId: row.owner_id,
    tenantId: row.tenant_id,
    tenantName: row.tenant_name,
    tenantEmail: row.tenant_email,
    timeline: row.timeline,
    profile: row.occupant_profile,
    slot: row.visit_slot,
    budgetConfirmed: Boolean(row.budget_confirmed),
    note: row.intro_note,
    status: row.status,
    createdAt: formatTimeLabel(row.created_at),
  };
}

async function buildPropertyMetaMap(reqRows, baseList) {
  const map = new Map();
  (baseList || []).forEach((p) => map.set(p.id, p));
  if (!supa || !Array.isArray(reqRows) || reqRows.length === 0) return map;

  const missingIds = [...new Set(reqRows.map((r) => r.property_id).filter((id) => id && !map.has(id)))];
  if (missingIds.length === 0) return map;

  try {
    const { data: metaRows } = await supa
      .from('properties')
      .select('id, title, locality, pincode, owner_name')
      .in('id', missingIds);
    (metaRows || []).forEach((m) => {
      map.set(m.id, {
        id: m.id,
        title: m.title,
        locality: m.locality,
        pincode: m.pincode,
        ownerName: m.owner_name,
      });
    });
  } catch (err) {
    reportClientError('prop-meta', err);
  }
  return map;
}

async function refreshFlagCounts() {
  if (!supa) return;
  try {
    const { data: countRows, error: countErr } = await supa.rpc('get_property_flag_counts');
    if (!countErr && Array.isArray(countRows)) {
      const next = {};
      countRows.forEach((row) => {
        next[row.property_id] = Number(row.flag_count || 0);
      });
      flagCountsByProperty = next;
    }
  } catch {
    // RPC not installed yet; ignore cleanly
  }
}

function getSearchFilters() {
  const areaEl = document.getElementById('search-area');
  const pinEl = document.getElementById('search-pincode');
  const bhkEl = document.getElementById('search-bhk');
  const profileEl = document.getElementById('search-profile');
  const sortEl = document.getElementById('sort-select');
  return {
    areaQuery: (areaEl?.value || '').trim(),
    pinQuery: (pinEl?.value || '').replace(/\D/g, '').trim(),
    bhk: bhkEl?.value || 'ALL',
    profile: profileEl?.value || 'ALL',
    sort: sortEl?.value || 'featured',
    category: activeCategory,
  };
}

function hasActiveFilters(f) {
  return Boolean(
    f.areaQuery ||
    f.pinQuery ||
    f.bhk !== 'ALL' ||
    f.profile !== 'ALL' ||
    f.category !== 'ALL'
  );
}

async function loadPublicListings({ reset = true } = {}) {
  if (!supa) {
    renderListings();
    return;
  }

  const seq = ++listingsQuerySeq;
  const f = getSearchFilters();
  const from = reset ? 0 : listingsOffset;
  const to = from + PAGE_SIZE - 1;
  isLoadingListings = true;
  updateLoadMoreUI();

  try {
    let query = supa
      .from('properties')
      .select('*', { count: 'exact' })
      .eq('status', 'Available');

    if (f.pinQuery) query = query.ilike('pincode', `${f.pinQuery}%`);
    if (f.bhk !== 'ALL') query = query.eq('bhk', f.bhk);

    if (f.profile === 'Family') query = query.eq('rule_family', true);
    else if (f.profile === 'Working Professionals') query = query.eq('rule_working_professionals', true);
    else if (f.profile === 'Bachelors' || f.profile === 'Students') query = query.eq('rule_bachelors', true);

    if (f.areaQuery) {
      const safeTerm = f.areaQuery.replace(/[,()%.*\\]/g, ' ').trim();
      if (safeTerm) {
        const pattern = `*${safeTerm}*`;
        query = query.or(
          `locality.ilike.${pattern},title.ilike.${pattern},description.ilike.${pattern},furnishing.ilike.${pattern}`
        );
      }
    }

    if (f.category === 'PETS') query = query.eq('rule_pets', true);
    else if (f.category === 'RENOVATED') query = query.eq('feat_newly_renovated', true);
    else if (f.category === 'METRO') query = query.eq('feat_near_metro', true);
    else if (f.category === 'IMMEDIATE') query = query.ilike('available_from', '%immediate%');
    else if (f.category === 'GATED') query = query.eq('feat_gated_society', true);
    else if (f.category === 'BACHELORS') query = query.eq('rule_bachelors', true);
    else if (f.category === 'VEG') query = query.eq('rule_veg_only', true);

    if (f.sort === 'rent_asc') query = query.order('rent', { ascending: true }).order('created_at', { ascending: false });
    else if (f.sort === 'rent_desc') query = query.order('rent', { ascending: false }).order('created_at', { ascending: false });
    else if (f.sort === 'area_desc') query = query.order('area_sqft', { ascending: false }).order('created_at', { ascending: false });
    else query = query.order('created_at', { ascending: false });

    const { data: propRows, count, error } = await query.range(from, to);
    if (seq !== listingsQuerySeq) return;

    if (error) {
      showToast('Could not load listings: ' + error.message, 'error');
      reportClientError('load-listings', error);
      return;
    }

    const mapped = (propRows || []).map(mapPropertyRow);
    if (reset) {
      listings = mapped;
      listingsOffset = mapped.length;
    } else {
      const existingIds = new Set(listings.map((x) => x.id));
      const fresh = mapped.filter((x) => !existingIds.has(x.id));
      listings = [...listings, ...fresh];
      listingsOffset = from + mapped.length;
    }
    listingsTotalCount = typeof count === 'number' ? count : listings.length;
    if (!hasActiveFilters(f)) availableTotalCount = listingsTotalCount;
    else if (listingsTotalCount > 0) availableTotalCount = Math.max(availableTotalCount, listingsTotalCount);
    hasMoreListings = listings.length < listingsTotalCount;

    if (reset) await refreshFlagCounts();
  } finally {
    if (seq === listingsQuerySeq) {
      isLoadingListings = false;
      renderListings();
    }
  }
}

async function refreshNotifications() {
  if (!supa || !currentUser) {
    emailLogs = [];
    return;
  }
  const { data: noteRows, error } = await supa
    .from('notifications')
    .select('id, recipient_email, subject, body, created_at')
    .eq('recipient_id', currentUser.id)
    .order('created_at', { ascending: false })
    .limit(100);
  if (!error) {
    emailLogs = (noteRows || []).map((n) => ({
      id: n.id,
      to: n.recipient_email,
      subject: n.subject,
      body: n.body,
      time: formatTimeLabel(n.created_at),
    }));
  }
}

async function refreshOwnerData() {
  if (!supa || !currentUser || currentUser.role !== 'landlord') return;

  const [ownedRes, reqRes, contactRes] = await Promise.all([
    supa.from('properties').select('*').eq('owner_id', currentUser.id).order('created_at', { ascending: false }),
    supa.from('visit_requests').select('*').eq('owner_id', currentUser.id).order('created_at', { ascending: false }).limit(200),
    supa.from('property_contacts').select('property_id, owner_email, owner_phone').eq('owner_id', currentUser.id),
  ]);

  ownerListings = !ownedRes.error && Array.isArray(ownedRes.data) ? ownedRes.data.map(mapPropertyRow) : [];
  const propMap = await buildPropertyMetaMap(reqRes.data, ownerListings);
  requests = !reqRes.error && Array.isArray(reqRes.data) ? reqRes.data.map((r) => mapRequestRow(r, propMap)) : [];

  const nextContacts = {};
  if (!contactRes.error && Array.isArray(contactRes.data)) {
    contactRes.data.forEach((c) => {
      nextContacts[c.property_id] = { ownerEmail: c.owner_email, ownerPhone: c.owner_phone };
    });
  }
  contactsByProperty = nextContacts;

  await refreshNotifications();

  try {
    const { data: tfCountRows, error: tfCountErr } = await supa.rpc('get_tenant_flag_counts');
    const nextCounts = {};
    if (!tfCountErr && Array.isArray(tfCountRows)) {
      tfCountRows.forEach((row) => {
        nextCounts[row.tenant_id] = Number(row.flag_count || 0);
      });
    }
    tenantFlagCountsById = nextCounts;
  } catch {
    tenantFlagCountsById = {};
  }

  try {
    const { data: tfRows, error: tfErr } = await supa
      .from('tenant_flags')
      .select('id, tenant_id, reporter_id, reporter_email, reason, note, created_at')
      .eq('reporter_id', currentUser.id);
    tenantFlags = !tfErr && Array.isArray(tfRows)
      ? tfRows.map((f) => ({
          id: f.id,
          tenantId: f.tenant_id,
          reporterId: f.reporter_id,
          reporterEmail: f.reporter_email,
          reason: f.reason,
          note: f.note || '',
          createdAt: formatTimeLabel(f.created_at),
        }))
      : [];
  } catch {
    tenantFlags = [];
  }
}

async function refreshTenantData() {
  if (!supa || !currentUser || currentUser.role !== 'tenant') return;

  const [reqRes, contactRes] = await Promise.all([
    supa.from('visit_requests').select('*').eq('tenant_id', currentUser.id).order('created_at', { ascending: false }).limit(200),
    supa.from('property_contacts').select('property_id, owner_email, owner_phone'),
  ]);

  const propMap = await buildPropertyMetaMap(reqRes.data, listings);
  requests = !reqRes.error && Array.isArray(reqRes.data) ? reqRes.data.map((r) => mapRequestRow(r, propMap)) : [];

  const nextContacts = {};
  if (!contactRes.error && Array.isArray(contactRes.data)) {
    contactRes.data.forEach((c) => {
      nextContacts[c.property_id] = { ownerEmail: c.owner_email, ownerPhone: c.owner_phone };
    });
  }
  contactsByProperty = nextContacts;

  await refreshNotifications();

  try {
    const { data: flagRows, error: flagErr } = await supa
      .from('listing_flags')
      .select('id, property_id, reporter_id, reporter_email, reason, note, created_at')
      .eq('reporter_id', currentUser.id);
    flags = !flagErr && Array.isArray(flagRows)
      ? flagRows.map((f) => ({
          id: f.id,
          propertyId: f.property_id,
          reporterId: f.reporter_id,
          reporterEmail: f.reporter_email,
          reason: f.reason,
          note: f.note || '',
          createdAt: formatTimeLabel(f.created_at),
        }))
      : [];
  } catch {
    flags = [];
  }
}

async function hydrateFromSupabase() {
  if (!supa) return;
  lastProfileSyncError = '';
  profileNeedsPhone = false;

  let authUserId = null;
  let clerkUser = null;

  if (isClerkConfigured) {
    const clerk = await ensureClerkLoaded();
    if (clerk && clerk.user && clerk.session) {
      clerkUser = clerk.user;
      authUserId = clerk.user.id;
    }
  } else {
    const { data: sessionData } = await supa.auth.getSession();
    authUserId = sessionData?.session?.user?.id || null;
  }

  if (authUserId) {
    let prof = null;
    const { data: profWithPhone, error: profErr } = await supa
      .from('profiles')
      .select('id, full_name, email, phone, role')
      .eq('id', authUserId)
      .maybeSingle();

    if (profErr) {
      const msg = String(profErr.message || '').toLowerCase();
      if (isClerkConfigured && (msg.includes('invalid input syntax for type uuid') || msg.includes('jwt') || msg.includes('no suitable key') || profErr.code === '22P02')) {
        lastProfileSyncError = 'Please enable Clerk in Supabase Third-Party Auth and run supabase/switch_to_clerk_auth.sql in SQL Editor.';
      } else {
        reportClientError('profile-load', profErr);
      }
    } else {
      prof = profWithPhone;
    }

    // First-time Clerk login/verification: create public.profiles row in Supabase.
    // NOTE: Server trigger overwrites id & email strictly from signed Clerk JWT claims.
    if (!prof && isClerkConfigured && clerkUser && !lastProfileSyncError) {
      const meta = clerkUser.unsafeMetadata || {};
      const email = normalizeEmail(
        pendingClerkVerify?.email ||
        clerkUser.primaryEmailAddress?.emailAddress ||
        clerkUser.emailAddresses?.[0]?.emailAddress ||
        ''
      );
      const rawName = String(pendingClerkVerify?.name || meta.full_name || clerkUser.fullName || email.split('@')[0] || 'User').trim();
      const safeName = rawName.length >= 2 ? rawName : 'User';
      const phone = normalizePhone(replacementPhone || pendingClerkVerify?.phone || meta.phone || '');
      const rawRole = pendingClerkVerify?.role || meta.role || authContextRole || 'tenant';
      const safeRole = rawRole === 'landlord' ? 'landlord' : 'tenant';

      const { data: insertedProf, error: insertErr } = await supa
        .from('profiles')
        .insert({
          id: authUserId,
          full_name: safeName,
          email,
          phone,
          role: safeRole,
        })
        .select('id, full_name, email, phone, role')
        .single();

      if (insertErr) {
        const errMsg = String(insertErr.message || '').toLowerCase();
        if (errMsg.includes('email claim missing') || errMsg.includes('customize session token')) {
          lastProfileSyncError = 'Clerk session token is missing email claims. In Clerk Dashboard → Sessions → Customize session token, add {"email":"{{user.primary_email_address}}","email_verified":"{{user.email_verified}}"}.';
        } else if (errMsg.includes('verify your email')) {
          lastProfileSyncError = 'Please verify your email address before completing registration.';
        } else if (errMsg.includes('cannot be registered') || errMsg.includes('permanently blocked')) {
          lastProfileSyncError = 'This account cannot be registered. Contact flatconnectio@gmail.com if you believe this is a mistake.';
        } else if (errMsg.includes('mobile number already exists') || errMsg.includes('idx_profiles_phone_unique')) {
          profileNeedsPhone = true;
          lastProfileSyncError = 'This mobile number is already used by another account. Enter a different number, or email flatconnectio@gmail.com if it is yours.';
        } else if (errMsg.includes('valid mobile number')) {
          profileNeedsPhone = true;
          lastProfileSyncError = 'Enter a valid mobile number (10 to 15 digits) to finish setting up your account.';
        } else if (errMsg.includes('email already exists')) {
          lastProfileSyncError = 'An account with this email already exists. Please sign in instead.';
        } else if (errMsg.includes('invalid input syntax for type uuid')) {
          lastProfileSyncError = 'Please enable Clerk in Supabase Third-Party Auth and run supabase/switch_to_clerk_auth.sql in SQL Editor.';
        } else {
          lastProfileSyncError = insertErr.message || 'Could not create profile in Supabase.';
        }
        // Keep the session when only the phone needs replacing, so the user can fix it.
        if (!profileNeedsPhone) {
          try {
            if (clerkInstance) await signOutClerk();
          } catch {}
        }
      } else {
        prof = insertedProf;
        if (replacementPhone && typeof clerkUser.update === 'function') {
          clerkUser
            .update({ unsafeMetadata: { ...meta, phone } })
            .catch((err) => reportClientError('clerk-phone-sync', err));
        }
        replacementPhone = '';
      }
    }

    currentUser = prof
      ? {
          id: prof.id,
          name: prof.full_name,
          email: prof.email,
          phone: prof.phone || '',
          role: prof.role,
        }
      : null;
  } else {
    currentUser = null;
  }

  ownerListings = [];
  contactsByProperty = {};
  requests = [];
  emailLogs = [];
  flags = [];
  tenantFlags = [];
  tenantFlagCountsById = {};

  if (currentUser?.role === 'landlord') {
    await refreshOwnerData();
  } else {
    await loadPublicListings({ reset: true });
    if (currentUser?.role === 'tenant') {
      await refreshTenantData();
    }
  }
}

function updateBackendStatusBanner() {
  const clearBtn = document.getElementById('footer-reset-demo-btn');
  if (!clearBtn) return;
  clearBtn.classList.toggle('hidden', !localDemo);
}

// ==========================================================================
// Scoped Selectors
// ==========================================================================

function getMyOwnedListings() {
  if (!currentUser || currentUser.role !== 'landlord') return [];
  if (supa) return ownerListings;
  const email = normalizeEmail(currentUser.email);
  return listings.filter((p) => normalizeEmail(p.ownerEmail) === email);
}

function getMyLandlordRequests() {
  if (!currentUser || currentUser.role !== 'landlord') return [];
  const ownedIds = new Set(getMyOwnedListings().map((p) => p.id));
  if (supa) return requests.filter((r) => r.status !== 'Spam' && (ownedIds.has(r.propertyId) || r.ownerId === currentUser.id));
  const email = normalizeEmail(currentUser.email);
  return requests.filter(
    (r) => r.status !== 'Spam' && (ownedIds.has(r.propertyId) || normalizeEmail(r.ownerEmail) === email)
  );
}

function getMyTenantRequests() {
  if (!currentUser || currentUser.role !== 'tenant') return [];
  if (supa) return requests.filter((r) => r.tenantId === currentUser.id);
  const email = normalizeEmail(currentUser.email);
  return requests.filter((r) => normalizeEmail(r.tenantEmail) === email);
}

function getMyEmailLogs() {
  if (!currentUser) return [];
  const email = normalizeEmail(currentUser.email);
  return emailLogs.filter((em) => normalizeEmail(em.to) === email);
}

// IMPORTANT: Includes 'Spam' so reported tenants stay blocked from re-applying
function getTenantRequestForProperty(propertyId) {
  if (!currentUser || currentUser.role !== 'tenant') return null;
  if (supa) {
    return requests.find((r) => r.propertyId === propertyId && r.tenantId === currentUser.id) || null;
  }
  const email = normalizeEmail(currentUser.email);
  return (
    requests.find((r) => r.propertyId === propertyId && normalizeEmail(r.tenantEmail) === email) || null
  );
}

function getUnlockedContact(property) {
  if (!property) return null;
  if (supa) return contactsByProperty[property.id] || null;
  if (contactsByProperty[property.id]) return contactsByProperty[property.id];
  if (property.ownerEmail && property.ownerPhone) {
    return { ownerEmail: property.ownerEmail, ownerPhone: property.ownerPhone };
  }
  return null;
}

function getMyFlagForProperty(propertyId) {
  if (!currentUser || currentUser.role !== 'tenant') return null;
  if (supa) {
    return flags.find((f) => f.propertyId === propertyId && f.reporterId === currentUser.id) || null;
  }
  const email = normalizeEmail(currentUser.email);
  return flags.find((f) => f.propertyId === propertyId && normalizeEmail(f.reporterEmail) === email) || null;
}

function getFlagCountForProperty(propertyId) {
  if (supa) return Number(flagCountsByProperty[propertyId] || 0);
  return flags.filter((f) => f.propertyId === propertyId).length;
}

function getMyFlagForTenant(tenantId) {
  if (!currentUser || currentUser.role !== 'landlord' || !tenantId) return null;
  if (supa) {
    return tenantFlags.find((f) => f.tenantId === tenantId && f.reporterId === currentUser.id) || null;
  }
  const email = normalizeEmail(currentUser.email);
  return tenantFlags.find((f) => f.tenantId === tenantId && normalizeEmail(f.reporterEmail) === email) || null;
}

function getFlagCountForTenant(tenantId) {
  if (!tenantId) return 0;
  if (supa) return Number(tenantFlagCountsById[tenantId] || 0);
  return tenantFlags.filter((f) => f.tenantId === tenantId).length;
}

function updateLoadMoreUI() {
  const wrap = document.getElementById('load-more-wrap');
  const btn = document.getElementById('btn-load-more');
  const meta = document.getElementById('load-more-meta');
  if (!wrap || !btn || !meta) return;

  if (!supa || listings.length === 0 || (!hasMoreListings && listingsTotalCount <= PAGE_SIZE)) {
    wrap.classList.add('hidden');
    return;
  }

  wrap.classList.remove('hidden');
  meta.textContent = `Showing ${listings.length} of ${listingsTotalCount} direct-owner ${listingsTotalCount === 1 ? 'home' : 'homes'}`;
  btn.classList.toggle('hidden', !hasMoreListings);
  btn.disabled = isLoadingListings;
  btn.textContent = isLoadingListings ? 'Loading...' : 'Load More Homes';
}

// ==========================================================================
// Modals, Drawers & Toasts
// ==========================================================================

function syncBodyScroll() {
  const hasOpenOverlay = Array.from(document.querySelectorAll('.modal-backdrop, .drawer-backdrop')).some(
    (el) => !el.classList.contains('hidden')
  );
  document.body.style.overflow = hasOpenOverlay ? 'hidden' : '';
}

function openModal(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.remove('hidden');
  syncBodyScroll();
  if (id === 'modal-login') {
    resetPasswordVisibility();
    setTimeout(() => document.getElementById('login-email')?.focus(), 40);
  }
}

function closeModal(id) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.add('hidden');
  if (id === 'modal-login') {
    if (!currentUser) pendingPropertyId = null;
    if (typeof hideVerifyStep === 'function') hideVerifyStep();
    pendingClerkVerify = null;
    pendingPasswordReset = null;
    replacementPhone = '';
    if (profileNeedsPhone) {
      // Abandoned phone step: sign out so the next sign-in starts cleanly and returns here.
      profileNeedsPhone = false;
      signOutClerk().catch((err) => reportClientError('sign-out', err));
    }
  }
  if (id === 'modal-flag') flagPropertyId = null;
  if (id === 'modal-flag-tenant') flagTenantTarget = null;
  syncBodyScroll();
}

function closeDrawerRequests() {
  document.getElementById('drawer-requests')?.classList.add('hidden');
  syncBodyScroll();
}

function openConfirmModal(title, message, confirmLabel, onConfirm) {
  document.getElementById('confirm-title').textContent = title;
  document.getElementById('confirm-message').textContent = message;
  document.getElementById('btn-confirm-proceed').textContent = confirmLabel || 'Confirm';
  confirmCallback = onConfirm;
  openModal('modal-confirm');
}

function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  if (!container) return;
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  const span = document.createElement('span');
  span.textContent = message;
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.textContent = '✕';
  btn.setAttribute('aria-label', 'Dismiss notification');
  btn.addEventListener('click', () => el.remove());
  el.append(span, btn);
  container.appendChild(el);
  setTimeout(() => el.remove(), 4400);
}

// ==========================================================================
// Authentication (Supabase Auth OR clean local fallback)
// ==========================================================================

function displayRoleLabel(role) {
  return role === 'landlord' ? 'Owner' : 'Tenant';
}

function updateAuthModalLabels() {
  const titleEl = document.getElementById('auth-modal-title');
  const subtitleEl = document.getElementById('auth-role-subtitle');
  const submitBtn = document.getElementById('auth-submit-btn');
  const roleWord = displayRoleLabel(authContextRole);

  if (subtitleEl) subtitleEl.textContent = `${roleWord} Account Portal`;
  if (authTab === 'signin') {
    if (titleEl) titleEl.textContent = `Sign In as ${roleWord}`;
    if (submitBtn) submitBtn.textContent = `Sign In as ${roleWord}`;
  } else {
    if (titleEl) titleEl.textContent = `Create ${roleWord} Account`;
    if (submitBtn) submitBtn.textContent = `Create ${roleWord} Account`;
  }
}

function openAuthModalForRole(role) {
  authContextRole = role === 'landlord' ? 'landlord' : 'tenant';
  hideAuthError();
  updateAuthModalLabels();
  openModal('modal-login');
}

function renderAuthNav() {
  const container = document.getElementById('auth-nav-container');
  if (!container) return;

  if (!currentUser) {
    container.innerHTML = `
      <button id="btn-header-login" type="button" class="login-btn">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
          <path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path>
          <polyline points="22,6 12,13 2,6"></polyline>
        </svg>
        <span>Sign In</span>
      </button>
    `;
    document.getElementById('btn-header-login')?.addEventListener('click', () => {
      openAuthModalForRole(activeMode === 'landlord' ? 'landlord' : 'tenant');
    });
  } else {
    const roleLabel = displayRoleLabel(currentUser.role);
    container.innerHTML = `
      <div class="user-pill">
        <span class="user-role-tag">${escapeHtml(roleLabel)}</span>
        <div class="user-meta">
          <div class="user-meta-name">${escapeHtml(currentUser.name)}</div>
          <div class="user-meta-email">${escapeHtml(currentUser.email)}</div>
        </div>
        <button id="btn-header-logout" type="button" class="logout-link">Log out</button>
      </div>
    `;
    document.getElementById('btn-header-logout')?.addEventListener('click', handleLogout);
  }
  updateBadges();
}

function switchAuthTab(tab) {
  authTab = tab;
  const signinBtn = document.getElementById('auth-tab-signin');
  const signupBtn = document.getElementById('auth-tab-signup');
  const nameGroup = document.getElementById('auth-name-group');
  const nameInput = document.getElementById('login-name');
  const phoneGroup = document.getElementById('auth-phone-group');
  const phoneInput = document.getElementById('login-phone');
  const pwInput = document.getElementById('login-password');

  hideAuthError();

  if (tab === 'signin') {
    signinBtn.classList.add('is-active');
    signinBtn.setAttribute('aria-selected', 'true');
    signupBtn.classList.remove('is-active');
    signupBtn.setAttribute('aria-selected', 'false');
    nameGroup.classList.add('hidden');
    nameInput.required = false;
    phoneGroup?.classList.add('hidden');
    if (phoneInput) phoneInput.required = false;
    pwInput.autocomplete = 'current-password';
    document.getElementById('btn-forgot-password')?.classList.toggle('hidden', !isClerkConfigured);
  } else {
    signupBtn.classList.add('is-active');
    signupBtn.setAttribute('aria-selected', 'true');
    signinBtn.classList.remove('is-active');
    signinBtn.setAttribute('aria-selected', 'false');
    nameGroup.classList.remove('hidden');
    nameInput.required = true;
    phoneGroup?.classList.remove('hidden');
    if (phoneInput) phoneInput.required = true;
    pwInput.autocomplete = 'new-password';
    document.getElementById('btn-forgot-password')?.classList.add('hidden');
  }
  updateAuthModalLabels();
}

function resetPasswordVisibility() {
  const input = document.getElementById('login-password');
  const openEye = document.getElementById('eye-icon-open');
  const closedEye = document.getElementById('eye-icon-closed');
  const toggleBtn = document.getElementById('btn-toggle-pw');
  if (!input) return;
  input.type = 'password';
  openEye?.classList.remove('hidden');
  closedEye?.classList.add('hidden');
  toggleBtn?.setAttribute('aria-label', 'Show password');
}

function togglePasswordVisibility() {
  const input = document.getElementById('login-password');
  const openEye = document.getElementById('eye-icon-open');
  const closedEye = document.getElementById('eye-icon-closed');
  const toggleBtn = document.getElementById('btn-toggle-pw');
  if (!input) return;
  if (input.type === 'password') {
    input.type = 'text';
    openEye?.classList.add('hidden');
    closedEye?.classList.remove('hidden');
    toggleBtn?.setAttribute('aria-label', 'Hide password');
  } else {
    resetPasswordVisibility();
  }
}

function showAuthError(msg) {
  const box = document.getElementById('login-error');
  box.textContent = msg;
  box.classList.remove('hidden');
}

function hideAuthError() {
  const box = document.getElementById('login-error');
  box.textContent = '';
  box.classList.add('hidden');
}

function formatClerkError(err) {
  const first = err?.errors?.[0];
  const code = String(first?.code || '').toLowerCase();
  if (code === 'form_identifier_exists') {
    return 'An account with this email already exists. Please switch to Sign In.';
  }
  if (code === 'form_password_pwned') {
    return 'This password has appeared in a known data breach. Please choose a stronger password.';
  }
  if (code === 'form_password_length_too_short') {
    return first?.longMessage || `Password must be at least ${clerkMinPasswordLength} characters long.`;
  }
  if (code === 'form_code_incorrect') {
    return 'That verification code is incorrect. Please check your email and try again.';
  }
  if (code === 'verification_expired') {
    return 'That verification code expired. Click "Resend Code" to get a new one.';
  }
  if (code === 'verification_already_verified') {
    return 'Your email is already verified. Click "Verify Email & Continue" again or switch to Sign In.';
  }
  if (code === 'too_many_requests') {
    return 'Too many attempts right now. Please wait a minute and try again.';
  }
  if (code === 'form_password_incorrect') {
    return 'Incorrect password. Please try again.';
  }
  if (code === 'form_identifier_not_found') {
    return 'No account found with this email. Please switch to Create Account first.';
  }
  return first?.longMessage || first?.message || err?.message || 'Authentication failed. Please try again.';
}

function getClerkSessionId(resource, clerk) {
  return (
    resource?.createdSessionId ||
    clerk?.client?.signUp?.createdSessionId ||
    clerk?.client?.signIn?.createdSessionId ||
    clerk?.client?.lastActiveSessionId ||
    clerk?.client?.sessions?.[0]?.id ||
    null
  );
}

function showClerkSecurityFallback(show) {
  const btn = document.getElementById('btn-verify-clerk-ui');
  if (btn) btn.classList.toggle('hidden', !show);
}

function openClerkFallbackUI() {
  if (!clerkInstance || typeof clerkInstance.openSignUp !== 'function') return;
  const meta = pendingClerkVerify || {
    email: normalizeEmail(document.getElementById('login-email')?.value || ''),
    name: document.getElementById('login-name')?.value.trim() || '',
    phone: normalizePhone(document.getElementById('login-phone')?.value || ''),
    role: authContextRole,
  };
  const { firstName, lastName } = splitFullName(meta.name);
  clerkFallbackActive = true;
  closeModal('modal-login');
  clerkInstance.openSignUp({
    initialValues: {
      emailAddress: meta.email || undefined,
      firstName,
      lastName,
    },
    unsafeMetadata: {
      full_name: meta.name,
      phone: meta.phone,
      role: meta.role,
    },
  });
}

// Show exactly one step of the sign-in dialog
function showAuthPanel(panelId) {
  ['auth-form', 'auth-verify-form', 'auth-reset-form', 'auth-phone-form'].forEach((id) => {
    document.getElementById(id)?.classList.toggle('hidden', id !== panelId);
  });
  document.querySelector('#modal-login .auth-tabs')?.classList.toggle('hidden', panelId !== 'auth-form');
}

function setFormError(id, msg) {
  const box = document.getElementById(id);
  if (!box) return;
  box.textContent = msg || '';
  box.classList.toggle('hidden', !msg);
}

// ---- Replace a rejected phone number (keeps the Clerk session) ----

function showPhoneStep(message) {
  if (document.getElementById('modal-login')?.classList.contains('hidden')) openModal('modal-login');
  showAuthPanel('auth-phone-form');
  setFormError('phone-fix-error', message);
  document.getElementById('auth-modal-title').textContent = 'Update Mobile Number';
  setTimeout(() => document.getElementById('phone-fix-input')?.focus(), 60);
}

async function handlePhoneFixSubmit(e) {
  e.preventDefault();
  const phone = normalizePhone(document.getElementById('phone-fix-input').value);
  if (phone.length < 10 || phone.length > 15) {
    setFormError('phone-fix-error', 'Please enter a valid mobile number (10 to 15 digits).');
    return;
  }
  const submitBtn = document.getElementById('phone-fix-submit-btn');
  submitBtn.disabled = true;
  try {
    replacementPhone = phone;
    const role = pendingClerkVerify?.role || clerkInstance?.user?.unsafeMetadata?.role || authContextRole;
    if (await finishAuthenticatedFlow(role)) document.getElementById('auth-phone-form').reset();
  } catch (err) {
    reportClientError('phone-fix', err);
    setFormError('phone-fix-error', 'Could not save your number. Please try again.');
  } finally {
    submitBtn.disabled = false;
  }
}

// ---- Forgot password (Clerk emailed code) ----

async function sendPasswordResetCode(email) {
  const clerk = await ensureClerkLoaded();
  if (!clerk) throw new Error('Authentication service could not load. Please refresh the page and try again.');
  await clerk.client.signIn.create({ strategy: 'reset_password_email_code', identifier: email });
}

async function handleForgotPassword() {
  if (backendUnavailable) {
    showAuthError(BACKEND_UNAVAILABLE_MESSAGE);
    return;
  }
  const email = normalizeEmail(document.getElementById('login-email').value);
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
    showAuthError('Enter your email address above, then choose "Forgot password?" again.');
    document.getElementById('login-email').focus();
    return;
  }
  const btn = document.getElementById('btn-forgot-password');
  btn.disabled = true;
  hideAuthError();
  try {
    await sendPasswordResetCode(email);
    pendingPasswordReset = { email, role: authContextRole };
    document.getElementById('auth-reset-form').reset();
    setFormError('reset-error', '');
    document.getElementById('reset-notice-text').textContent =
      `We sent a reset code to ${email}. Enter it below with your new password.`;
    document.getElementById('auth-modal-title').textContent = 'Reset Password';
    showAuthPanel('auth-reset-form');
    document.getElementById('reset-code').focus();
  } catch (err) {
    showAuthError(formatClerkError(err));
  } finally {
    btn.disabled = false;
  }
}

async function handleResendResetCode() {
  if (!pendingPasswordReset) return;
  const btn = document.getElementById('btn-resend-reset');
  btn.disabled = true;
  try {
    await sendPasswordResetCode(pendingPasswordReset.email);
    setFormError('reset-error', '');
    showToast('Reset code resent to your email.', 'success');
  } catch (err) {
    setFormError('reset-error', formatClerkError(err));
  } finally {
    btn.disabled = false;
  }
}

async function handlePasswordResetSubmit(e) {
  e.preventDefault();
  if (!pendingPasswordReset) return;
  const { email, role } = pendingPasswordReset;
  const code = document.getElementById('reset-code').value.replace(/\D/g, '');
  const password = document.getElementById('reset-password').value;
  if (code.length < 6) {
    setFormError('reset-error', 'Please enter the 6-digit code sent to your email.');
    return;
  }
  if (password.length < clerkMinPasswordLength) {
    setFormError('reset-error', `Password must be at least ${clerkMinPasswordLength} characters long.`);
    return;
  }
  const submitBtn = document.getElementById('reset-submit-btn');
  submitBtn.disabled = true;
  setFormError('reset-error', '');
  try {
    const clerk = await ensureClerkLoaded();
    if (!clerk) throw new Error('Authentication service could not load. Please refresh the page and try again.');
    let res = clerk.client.signIn;
    // If the code was accepted but the password was rejected, only the password is still needed.
    if (res.status !== 'needs_new_password') {
      res = await res.attemptFirstFactor({ strategy: 'reset_password_email_code', code, password });
    }
    if (res.status === 'needs_new_password') res = await res.resetPassword({ password });

    if (res.status === 'complete') {
      await clerk.setActive({ session: getClerkSessionId(res, clerk) });
      pendingPasswordReset = null;
      document.getElementById('auth-reset-form').reset();
      await finishAuthenticatedFlow(role);
      return;
    }
    if (await startEmailSecondFactor(res, clerk, email, role)) {
      pendingPasswordReset = null;
      return;
    }
    setFormError('reset-error', `Additional verification is required to sign in (status: ${res.status || 'unknown'}).`);
  } catch (err) {
    setFormError('reset-error', formatClerkError(err));
  } finally {
    submitBtn.disabled = false;
  }
}

// Returns true when an emailed second-factor code was sent and the code step is showing
async function startEmailSecondFactor(res, clerk, email, role) {
  if (res.status !== 'needs_second_factor' && res.status !== 'needs_client_trust') return false;
  const factor = (res.supportedSecondFactors || []).find((f) => f.strategy === 'email_code');
  if (!factor) return false;
  await clerk.client.signIn.prepareSecondFactor({
    strategy: 'email_code',
    emailAddressId: factor.emailAddressId,
  });
  showVerifyStep({ mode: 'signin', email, role, emailAddressId: factor.emailAddressId });
  return true;
}

function showVerifyStep(meta) {
  pendingClerkVerify = meta;
  const noticeEl = document.getElementById('verify-notice-text');
  const codeInput = document.getElementById('verify-code');
  const errBox = document.getElementById('verify-error');
  const titleEl = document.getElementById('auth-modal-title');
  const submitBtn = document.getElementById('verify-submit-btn');

  showAuthPanel('auth-verify-form');
  showClerkSecurityFallback(false);
  if (errBox) {
    errBox.textContent = '';
    errBox.classList.add('hidden');
  }
  if (codeInput) codeInput.value = '';
  if (titleEl) titleEl.textContent = 'Confirm Email Address';
  if (noticeEl) {
    noticeEl.textContent = `We sent a verification code to ${meta.email}. Enter it below to confirm your account.`;
  }
  if (submitBtn) {
    submitBtn.textContent = meta.mode === 'signup' ? `Verify & Create ${displayRoleLabel(meta.role)} Account` : 'Verify & Sign In';
  }
  setTimeout(() => codeInput?.focus(), 40);
}

function hideVerifyStep() {
  const errBox = document.getElementById('verify-error');
  showAuthPanel('auth-form');
  showClerkSecurityFallback(false);
  if (errBox) {
    errBox.textContent = '';
    errBox.classList.add('hidden');
  }
  updateAuthModalLabels();
}

function showVerifyError(msg) {
  const box = document.getElementById('verify-error');
  if (!box) return;
  box.textContent = msg;
  box.classList.remove('hidden');
}

async function finishAuthenticatedFlow(expectedRole) {
  await hydrateFromSupabase();
  if (profileNeedsPhone) {
    showPhoneStep(lastProfileSyncError);
    return false;
  }
  if (lastProfileSyncError) {
    showAuthError(lastProfileSyncError);
    hideVerifyStep();
    return false;
  }
  if (!currentUser) {
    showAuthError('Could not load account profile. Please ensure Clerk Third-Party Auth is enabled in Supabase and supabase/switch_to_clerk_auth.sql has been run.');
    hideVerifyStep();
    return false;
  }
  if (currentUser.role !== expectedRole) {
    const expected = displayRoleLabel(currentUser.role);
    if (isClerkConfigured && clerkInstance) {
      await signOutClerk();
    } else if (supa) {
      await supa.auth.signOut();
    }
    currentUser = null;
    hideVerifyStep();
    showAuthError(`This email is registered as ${expected === 'Owner' ? 'an Owner' : 'a Tenant'}. Please use the ${expected === 'Owner' ? 'Owners' : 'Tenants'} tab to sign in.`);
    return false;
  }

  pendingClerkVerify = null;
  clerkFallbackActive = false;
  hideAuthError();
  hideVerifyStep();
  document.getElementById('auth-form').reset();
  const targetProperty = pendingPropertyId;
  pendingPropertyId = null;

  closeModal('modal-login');
  renderAuthNav();
  renderEmailLogs();
  showToast(`Signed in as ${displayRoleLabel(currentUser.role)} (${currentUser.email})`, 'success');

  if (currentUser.role === 'landlord') {
    switchMode('landlord');
    syncLandlordFormEmail();
  } else {
    switchMode('tenant');
    if (targetProperty) openPropertyDetail(targetProperty);
  }
  return true;
}

async function finalizeSignUpResource(signUpObj, clerk, meta) {
  let current = signUpObj;

  // Auto-populate any missing fields Clerk asks for after email verification
  if (current?.status === 'missing_requirements' && Array.isArray(current.missingFields) && current.missingFields.length > 0) {
    const patch = {};
    const { firstName, lastName } = splitFullName(meta.name);
    if (current.missingFields.includes('first_name') && firstName) patch.firstName = firstName;
    if (current.missingFields.includes('last_name') && lastName) patch.lastName = lastName;
    if (current.missingFields.includes('password') && meta.password) patch.password = meta.password;
    if (Object.keys(patch).length > 0 && typeof current.update === 'function') {
      current = await current.update(patch);
    }
  }

  if (current?.status === 'complete') {
    const sessionId = getClerkSessionId(current, clerk);
    if (sessionId) {
      await clerk.setActive({ session: sessionId });
    }
    if (sessionId || clerk.session) {
      await finishAuthenticatedFlow(meta.role);
      return true;
    }
  }

  if (current?.status === 'needs_protect_check' || current?.protectCheck) {
    showClerkSecurityFallback(true);
    showVerifyError('An additional security check is required to finish creating your account. Click "Complete Security Check" below.');
    return false;
  }

  const missing = Array.isArray(current?.missingFields) && current.missingFields.length > 0
    ? `Missing: ${current.missingFields.join(', ')}. `
    : '';
  const unverified = Array.isArray(current?.unverifiedFields) && current.unverifiedFields.length > 0
    ? `Unverified: ${current.unverifiedFields.join(', ')}. `
    : '';
  const emailStatus = current?.verifications?.emailAddress?.status || 'unknown';
  console.warn('Clerk signup incomplete:', {
    status: current?.status,
    missingFields: current?.missingFields,
    unverifiedFields: current?.unverifiedFields,
    emailStatus,
    hasSessionId: Boolean(current?.createdSessionId),
  });
  showClerkSecurityFallback(true);
  showVerifyError(
    `Verification not complete (status: ${current?.status || 'unknown'}, email: ${emailStatus}). ${missing}${unverified}You can also click "Complete Security Check" below.`
  );
  return false;
}

async function handleVerifySubmit(e) {
  e.preventDefault();
  if (!pendingClerkVerify || !isClerkConfigured) return;
  const rawCode = document.getElementById('verify-code').value;
  const code = rawCode.replace(/\D/g, '');
  const submitBtn = document.getElementById('verify-submit-btn');
  const errBox = document.getElementById('verify-error');
  if (errBox) errBox.classList.add('hidden');
  showClerkSecurityFallback(false);

  if (code.length < 4) {
    showVerifyError('Please enter the 6-digit verification code sent to your email.');
    return;
  }

  submitBtn.disabled = true;
  try {
    const clerk = await ensureClerkLoaded();
    if (!clerk) {
      showVerifyError('Authentication service is still loading. Please try again.');
      return;
    }

    if (pendingClerkVerify.mode === 'signup') {
      let attempt;
      try {
        attempt = await clerk.client.signUp.attemptEmailAddressVerification({ code });
      } catch (err) {
        const errCode = String(err?.errors?.[0]?.code || '').toLowerCase();
        if (errCode === 'verification_already_verified') {
          attempt = clerk.client.signUp;
        } else {
          throw err;
        }
      }
      await finalizeSignUpResource(attempt, clerk, pendingClerkVerify);
    } else {
      const attempt = await clerk.client.signIn.attemptSecondFactor({
        strategy: 'email_code',
        code,
      });
      if (attempt.status === 'complete') {
        const sessionId = getClerkSessionId(attempt, clerk);
        if (sessionId) await clerk.setActive({ session: sessionId });
        if (sessionId || clerk.session) {
          await finishAuthenticatedFlow(pendingClerkVerify.role);
          return;
        }
      }
      if (attempt.status === 'needs_protect_check' || attempt.protectCheck) {
        showClerkSecurityFallback(true);
        showVerifyError('Additional security verification is required. Click "Complete Security Check" below.');
        return;
      }
      showVerifyError(`Sign-in verification incomplete (status: ${attempt.status || 'unknown'}). Please try again.`);
    }
  } catch (err) {
    showVerifyError(formatClerkError(err));
  } finally {
    submitBtn.disabled = false;
  }
}

async function handleResendVerifyCode() {
  if (!pendingClerkVerify || !isClerkConfigured) return;
  const resendBtn = document.getElementById('btn-resend-verify');
  if (resendBtn) resendBtn.disabled = true;
  try {
    const clerk = await ensureClerkLoaded();
    if (!clerk) return;
    if (pendingClerkVerify.mode === 'signup') {
      try {
        await clerk.client.signUp.prepareEmailAddressVerification({ strategy: 'email_code' });
      } catch (err) {
        const errCode = String(err?.errors?.[0]?.code || '').toLowerCase();
        if (errCode === 'verification_already_verified') {
          await finalizeSignUpResource(clerk.client.signUp, clerk, pendingClerkVerify);
          return;
        }
        throw err;
      }
    } else {
      await clerk.client.signIn.prepareSecondFactor({
        strategy: 'email_code',
        emailAddressId: pendingClerkVerify.emailAddressId,
      });
    }
    showToast('Verification code resent to your email.', 'success');
  } catch (err) {
    showVerifyError(formatClerkError(err));
  } finally {
    if (resendBtn) resendBtn.disabled = false;
  }
}

async function handleAuthSubmit(e) {
  e.preventDefault();
  if (backendUnavailable) {
    showAuthError(BACKEND_UNAVAILABLE_MESSAGE);
    return;
  }
  const submitBtn = document.getElementById('auth-submit-btn');
  const name = document.getElementById('login-name').value.trim();
  const email = normalizeEmail(document.getElementById('login-email').value);
  const rawPhone = document.getElementById('login-phone')?.value.trim() || '';
  const phoneDigits = rawPhone.replace(/\D/g, '');
  const normalizedPhone = normalizePhone(rawPhone);
  const password = document.getElementById('login-password').value;
  const role = authContextRole;

  const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
  const blockedFake = ['test@test.com', 'fake@fake.com', 'a@a.com', 'abc@abc.com'];

  if (!emailRegex.test(email) || blockedFake.includes(email)) {
    showAuthError('Please enter a valid email address (e.g., name@gmail.com).');
    return;
  }
  const minPw = authTab === 'signup' && isClerkConfigured ? clerkMinPasswordLength : 8;
  if (password.length < minPw) {
    showAuthError(`Password must be at least ${minPw} characters long.`);
    return;
  }
  if (authTab === 'signup') {
    if (name.length < 2) {
      showAuthError('Please enter your full name (at least 2 characters).');
      return;
    }
    if (phoneDigits.length < 10 || phoneDigits.length > 15) {
      showAuthError('Please enter a valid mobile number (10 to 15 digits).');
      return;
    }
  }

  submitBtn.disabled = true;
  try {
    if (supa && isClerkConfigured) {
      const clerk = await ensureClerkLoaded();
      if (!clerk) {
        showAuthError('Authentication service could not load. Please refresh the page and try again.');
        return;
      }

      if (authTab === 'signup') {
        try {
          const { firstName, lastName } = splitFullName(name);
          const signUpPayload = {
            emailAddress: email,
            password,
            unsafeMetadata: {
              full_name: name,
              phone: normalizedPhone,
              role,
            },
          };
          if (firstName) signUpPayload.firstName = firstName;
          if (lastName) signUpPayload.lastName = lastName;

          const signUpRes = await clerk.client.signUp.create(signUpPayload);

          if (signUpRes.status === 'complete') {
            pendingClerkVerify = { mode: 'signup', email, name, phone: normalizedPhone, role };
            const sessionId = getClerkSessionId(signUpRes, clerk);
            if (sessionId) await clerk.setActive({ session: sessionId });
            await finishAuthenticatedFlow(role);
            return;
          }

          if (signUpRes.status === 'needs_protect_check' || signUpRes.protectCheck) {
            pendingClerkVerify = { mode: 'signup', email, name, phone: normalizedPhone, role, password };
            showVerifyStep(pendingClerkVerify);
            showClerkSecurityFallback(true);
            showVerifyError('An additional security check is required. Click "Complete Security Check" below.');
            return;
          }

          await clerk.client.signUp.prepareEmailAddressVerification({ strategy: 'email_code' });
          showVerifyStep({ mode: 'signup', email, name, phone: normalizedPhone, role, password });
          return;
        } catch (err) {
          showAuthError(formatClerkError(err));
          return;
        }
      } else {
        try {
          const signInRes = await clerk.client.signIn.create({
            identifier: email,
            password,
          });

          if (signInRes.status === 'complete') {
            const sessionId = getClerkSessionId(signInRes, clerk);
            if (sessionId) await clerk.setActive({ session: sessionId });
            await finishAuthenticatedFlow(role);
            return;
          }

          if (await startEmailSecondFactor(signInRes, clerk, email, role)) return;

          if (signInRes.status === 'needs_protect_check' || signInRes.protectCheck) {
            showAuthError('Security check required to sign in. Please refresh and try again.');
            return;
          }

          showAuthError(`Additional verification is required to sign in (status: ${signInRes.status || 'unknown'}).`);
          return;
        } catch (err) {
          showAuthError(formatClerkError(err));
          return;
        }
      }
    } else if (supa) {
      if (authTab === 'signup') {
        const { data, error } = await supa.auth.signUp({
          email,
          password,
          options: { data: { full_name: name, role, phone: normalizedPhone } },
        });
        if (error) {
          const msg = String(error.message || '').toLowerCase();
          if (error.status === 429 || error.code === 'over_email_send_rate_limit' || msg.includes('rate limit')) {
            showAuthError('Too many confirmation emails were sent right now. Please wait a little while and try signing up again.');
          } else if (msg.includes('permanently blocked')) {
            showAuthError('This email address or mobile number is permanently blocked from creating a new account.');
          } else if (msg.includes('mobile number already exists')) {
            showAuthError('An account with this mobile number already exists. Please sign in instead.');
          } else if (msg.includes('database error saving new user')) {
            showAuthError('Could not create account — this email or mobile number may already be registered or blocked.');
          } else {
            showAuthError(error.message);
          }
          return;
        }
        if (!data.session) {
          hideAuthError();
          closeModal('modal-login');
          showToast('Account created! Please check your email to verify, then sign in.', 'success');
          return;
        }
      } else {
        const { error } = await supa.auth.signInWithPassword({ email, password });
        if (error) {
          showAuthError(error.message);
          return;
        }
      }

      await finishAuthenticatedFlow(role);
      return;
    } else {
      // Clean empty local storage fallback
      const passwordHash = await hashPassword(password);
      if (authTab === 'signup') {
        const emailHash = await hashIdentifier(email);
        const phoneHash = await hashIdentifier(normalizedPhone);
        if (bannedIdentifiers.some((b) => b.type === 'email' && b.hash === emailHash)) {
          showAuthError('This email address is permanently blocked from creating a new account.');
          return;
        }
        if (bannedIdentifiers.some((b) => b.type === 'phone' && b.hash === phoneHash)) {
          showAuthError('This mobile number is permanently blocked from creating a new account.');
          return;
        }
        if (accounts.find((a) => normalizeEmail(a.email) === email)) {
          showAuthError('An account with this email already exists. Switch to Sign In.');
          return;
        }
        if (accounts.find((a) => normalizePhone(a.phone) === normalizedPhone)) {
          showAuthError('An account with this mobile number already exists. Switch to Sign In.');
          return;
        }
        const id = 'user-' + Date.now();
        accounts.push({ id, name, email, phone: normalizedPhone, passwordHash, role });
        saveLocal(KEYS.ACCOUNTS, accounts);
        currentUser = { id, name, email, phone: normalizedPhone, role };
        emailLogs.unshift({
          id: 'em-' + Date.now(),
          to: email,
          subject: 'Welcome to Owner2Tenant',
          body: `Hi ${name}, your local ${displayRoleLabel(role).toLowerCase()} account (${email}) is ready.`,
          time: 'Just now',
        });
      } else {
        const match = accounts.find((a) => normalizeEmail(a.email) === email);
        if (!match) {
          showAuthError('No account found with this email. Switch to Create Account first.');
          return;
        }
        if (match.passwordHash !== passwordHash) {
          showAuthError('Incorrect password. Please try again.');
          return;
        }
        if (match.role !== role) {
          const expected = displayRoleLabel(match.role);
          showAuthError(`This email is registered as ${expected === 'Owner' ? 'an Owner' : 'a Tenant'}. Please use the ${expected === 'Owner' ? 'Owners' : 'Tenants'} tab to sign in.`);
          return;
        }
        currentUser = { id: match.id, name: match.name, email: match.email, phone: match.phone || '', role: match.role };
      }
      saveLocal(KEYS.USER, currentUser);
      saveLocal(KEYS.EMAILS, emailLogs);
    }

    hideAuthError();
    document.getElementById('auth-form').reset();
    const targetProperty = pendingPropertyId;
    pendingPropertyId = null;

    closeModal('modal-login');
    renderAuthNav();
    renderEmailLogs();
    showToast(
      `Signed in as ${displayRoleLabel(currentUser.role)} (${currentUser.email})`,
      'success'
    );

    if (currentUser.role === 'landlord') {
      switchMode('landlord');
      syncLandlordFormEmail();
    } else {
      switchMode('tenant');
      if (targetProperty) openPropertyDetail(targetProperty);
    }
  } finally {
    submitBtn.disabled = false;
  }
}

async function handleLogout() {
  if (supa) {
    if (isClerkConfigured && clerkInstance) {
      try {
        await signOutClerk();
      } catch {}
    } else {
      await supa.auth.signOut();
    }
    requests = [];
    emailLogs = [];
    contactsByProperty = {};
    flags = [];
    tenantFlags = [];
    tenantFlagCountsById = {};
  }
  currentUser = null;
  pendingPropertyId = null;
  pendingClerkVerify = null;
  lastProfileSyncError = '';
  selectedPropertyId = null;
  flagPropertyId = null;
  flagTenantTarget = null;
  if (!supa) saveLocal(KEYS.USER, null);

  closeDrawerRequests();
  closeModal('modal-detail');
  closeModal('modal-visit');
  closeModal('modal-flag');
  closeModal('modal-flag-tenant');
  closeModal('modal-email-log');
  renderAuthNav();
  // Owners never load the public list on refresh, so fetch it now
  if (supa) await loadPublicListings({ reset: true });
  switchMode('tenant');
  showToast('Logged out successfully.', 'info');
}

function openRoleNotice(message) {
  document.getElementById('role-notice-message').textContent = message;
  openModal('modal-role-notice');
}

// ==========================================================================
// Navigation & Badges
// ==========================================================================

function switchMode(mode) {
  if (!currentUser && mode === 'landlord') {
    openAuthModalForRole('landlord');
    showToast('Please sign in or create an account as an Owner to list properties or manage requests.', 'info');
    return;
  }

  if (currentUser) {
    if (mode === 'landlord' && currentUser.role === 'tenant') {
      pendingSwitchRole = 'landlord';
      openRoleNotice(
        'You are logged in as a Tenant. Please log out first and sign in as an Owner to list properties or manage requests.'
      );
      return;
    }
    if (mode === 'tenant' && currentUser.role === 'landlord') {
      pendingSwitchRole = 'tenant';
      openRoleNotice(
        'You are logged in as an Owner. Please log out first and sign in as a Tenant to browse and request visits.'
      );
      return;
    }
  }

  activeMode = mode;
  const tenantView = document.getElementById('view-tenant');
  const landlordView = document.getElementById('view-landlord');
  const tabTenant = document.getElementById('nav-tab-tenant');
  const tabLandlord = document.getElementById('nav-tab-landlord');

  if (mode === 'tenant') {
    tenantView.classList.remove('hidden');
    landlordView.classList.add('hidden');
    tabTenant.classList.add('is-active');
    tabTenant.setAttribute('aria-pressed', 'true');
    tabLandlord.classList.remove('is-active');
    tabLandlord.setAttribute('aria-pressed', 'false');
    renderListings();
  } else {
    tenantView.classList.add('hidden');
    landlordView.classList.remove('hidden');
    tabLandlord.classList.add('is-active');
    tabLandlord.setAttribute('aria-pressed', 'true');
    tabTenant.classList.remove('is-active');
    tabTenant.setAttribute('aria-pressed', 'false');
    syncLandlordFormEmail();
    renderLandlordInbox();
    renderLandlordListings();
    renderEmailLogs();
  }
  updateBadges();
}

function switchLandlordSubtab(sub) {
  if (!currentUser || currentUser.role !== 'landlord') {
    switchMode('landlord');
    return;
  }
  ['inbox', 'list', 'listings', 'emails'].forEach((tab) => {
    const panel = document.getElementById(`landlord-panel-${tab}`);
    const btn = document.getElementById(`subtab-${tab}`);
    const active = tab === sub;
    panel.classList.toggle('hidden', !active);
    btn.classList.toggle('is-active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  if (sub === 'list') syncLandlordFormEmail();
  if (sub === 'inbox') renderLandlordInbox();
  if (sub === 'listings') renderLandlordListings();
  if (sub === 'emails') renderEmailLogs();
}

function updateBadges() {
  const isLandlord = currentUser && currentUser.role === 'landlord';
  const myOwned = isLandlord ? getMyOwnedListings() : [];
  const totalMyListings = myOwned.length;
  const myLandlordReqs = isLandlord ? getMyLandlordRequests() : [];
  const myPending = myLandlordReqs.filter((r) => r.status === 'Pending').length;
  const myAccepted = myLandlordReqs.filter((r) => r.status === 'Accepted').length;
  const myEmails = getMyEmailLogs();
  const myTenantReqs = getMyTenantRequests();

  const toggleBadge = (id, count) => {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = String(count);
    el.classList.toggle('hidden', !(count > 0));
  };

  toggleBadge('landlord-unread-badge', isLandlord ? myPending : 0);
  toggleBadge('nav-email-badge', currentUser ? myEmails.length : 0);
  toggleBadge('tenant-req-badge', currentUser?.role === 'tenant' ? myTenantReqs.length : 0);

  const setText = (id, val) => {
    const el = document.getElementById(id);
    if (el) el.textContent = String(val);
  };
  setText('subtab-inbox-count', myPending);
  setText('subtab-listings-count', totalMyListings);
  setText('subtab-emails-count', myEmails.length);
  setText('kpi-listings', totalMyListings);
  setText('kpi-pending', myPending);
  setText('kpi-accepted', myAccepted);
  setText('kpi-emails', myEmails.length);
}

// ==========================================================================
// Tenant Discovery
// ==========================================================================

function renderCategoryChips() {
  const container = document.getElementById('category-chips');
  if (!container) return;
  container.innerHTML = CATEGORIES.map((cat) => {
    const active = activeCategory === cat.id;
    return `
      <button type="button" class="category-chip ${active ? 'is-active' : ''}" data-category="${escapeHtml(cat.id)}" aria-pressed="${active}">
        <span aria-hidden="true">${cat.icon}</span>
        <span>${escapeHtml(cat.label)}</span>
      </button>
    `;
  }).join('');
}

function updateLocalityPills() {
  const currentPin = document.getElementById('search-pincode').value.replace(/\D/g, '').trim();
  const currentArea = document.getElementById('search-area').value.trim().toLowerCase();
  document.querySelectorAll('#popular-localities .locality-pill').forEach((btn) => {
    const pinMatch = currentPin && btn.dataset.pincode === currentPin;
    const areaMatch = !currentPin && currentArea && String(btn.dataset.area || '').toLowerCase() === currentArea;
    btn.classList.toggle('is-active', Boolean(pinMatch || areaMatch));
  });
}

function getFilteredListings() {
  const areaQuery = document.getElementById('search-area').value.trim().toLowerCase();
  const pinQuery = document.getElementById('search-pincode').value.replace(/\D/g, '').trim();
  const bhk = document.getElementById('search-bhk').value;
  const profile = document.getElementById('search-profile').value;
  const sort = document.getElementById('sort-select').value;

  const filtered = listings.filter((p) => {
    const rules = p.rules || {};
    const features = p.features || {};

    if (p.status !== 'Available') return false;
    if (pinQuery && !String(p.pincode || '').startsWith(pinQuery)) return false;
    if (bhk !== 'ALL' && p.bhk !== bhk) return false;
    if (profile !== 'ALL' && !isProfileAllowedForProperty(profile, p)) return false;

    if (areaQuery) {
      const haystack = `${p.locality} ${p.title} ${p.description} ${p.furnishing}`.toLowerCase();
      if (!haystack.includes(areaQuery)) return false;
    }

    if (activeCategory === 'PETS' && !rules.pets) return false;
    if (activeCategory === 'RENOVATED' && !features.newlyRenovated) return false;
    if (activeCategory === 'METRO' && !features.nearMetro) return false;
    if (activeCategory === 'IMMEDIATE' && !String(p.availableFrom).toLowerCase().includes('immediate')) return false;
    if (activeCategory === 'GATED' && !features.gatedSociety) return false;
    if (activeCategory === 'BACHELORS' && !rules.bachelors) return false;
    if (activeCategory === 'VEG' && !rules.vegOnly) return false;
    return true;
  });

  if (sort === 'rent_asc') filtered.sort((a, b) => a.rent - b.rent);
  if (sort === 'rent_desc') filtered.sort((a, b) => b.rent - a.rent);
  if (sort === 'area_desc') filtered.sort((a, b) => b.areaSqft - a.areaSqft);
  return filtered;
}

function attachPhotoFallbacks(scope) {
  scope.querySelectorAll('img[data-photo]').forEach((img) => {
    const media = img.closest('.property-media, .detail-photo');
    img.addEventListener('error', () => media?.classList.add('is-broken'));
  });
}

function fallbackMarkup() {
  return `
    <div class="photo-fallback-ui" aria-hidden="true">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8">
        <path d="M3 10.5L12 3l9 7.5"></path>
        <path d="M5 9.5V20a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9.5"></path>
      </svg>
      <span>No photo provided</span>
    </div>
  `;
}

function renderListings() {
  const grid = document.getElementById('listings-grid');
  const empty = document.getElementById('listings-empty');
  const emptyTitle = document.getElementById('empty-title');
  const emptyDesc = document.getElementById('empty-desc');
  const resetBtn = document.getElementById('btn-reset-filters');
  const countEl = document.getElementById('results-count');
  if (!grid || !empty || !countEl) return;

  if (backendUnavailable) {
    countEl.textContent = 'Listings unavailable';
    grid.innerHTML = '';
    empty.classList.remove('hidden');
    emptyTitle.textContent = 'Could not load listings';
    emptyDesc.textContent = BACKEND_UNAVAILABLE_MESSAGE;
    resetBtn.classList.add('hidden');
    updateLoadMoreUI();
    return;
  }

  updateLocalityPills();
  const filtered = supa ? listings : getFilteredListings();
  const f = getSearchFilters();
  const filteredActive = hasActiveFilters(f);

  if (supa && isLoadingListings && filtered.length === 0) {
    countEl.textContent = 'Loading direct-owner homes...';
    empty.classList.add('hidden');
    updateLoadMoreUI();
    return;
  }

  const totalKnown = supa ? (filteredActive ? availableTotalCount : listingsTotalCount) : listings.filter((p) => p.status === 'Available').length;
  if (filtered.length === 0 && !filteredActive && totalKnown === 0) {
    countEl.textContent = '0 direct-owner homes listed yet';
    grid.innerHTML = '';
    empty.classList.remove('hidden');
    emptyTitle.textContent = 'No flats listed yet';
    emptyDesc.textContent = 'Only real homes posted directly by owners appear here. Check back soon as new ₹0 brokerage flats are added.';
    resetBtn.classList.add('hidden');
    updateLoadMoreUI();
    return;
  }

  if (supa) {
    countEl.textContent = listingsTotalCount > filtered.length
      ? `Showing ${filtered.length} of ${listingsTotalCount} direct-owner homes`
      : `Showing ${listingsTotalCount} direct-owner ${listingsTotalCount === 1 ? 'home' : 'homes'}`;
  } else {
    countEl.textContent = `Showing ${filtered.length} direct-owner ${filtered.length === 1 ? 'home' : 'homes'}`;
  }

  if (filtered.length === 0) {
    grid.innerHTML = '';
    empty.classList.remove('hidden');
    emptyTitle.textContent = 'No flats match those exact filters';
    emptyDesc.textContent = 'Try clearing the area name, pincode, or category filters to see all available homes.';
    resetBtn.classList.remove('hidden');
    updateLoadMoreUI();
    return;
  }

  empty.classList.add('hidden');
  grid.innerHTML = filtered
    .map((p) => {
      const safePhoto = sanitizePhotoUrl(p.photo);
      const myReq = getTenantRequestForProperty(p.id);
      const visStatus = myReq ? tenantVisibleStatus(myReq.status) : null;
      const rules = p.rules || {};
      const features = p.features || {};
      const flagCount = getFlagCountForProperty(p.id);

      let reqBadge = '';
      if (visStatus === 'Accepted') reqBadge = `<span class="req-pill accepted">✓ Contact Unlocked</span>`;
      else if (visStatus === 'Pending') reqBadge = `<span class="req-pill pending">⏳ Visit Requested</span>`;
      else if (visStatus === 'Declined' || visStatus === 'Closed') {
        reqBadge = `<span class="req-pill declined">Request ${escapeHtml(visStatus)}</span>`;
      }

      return `
        <article class="property-card" role="button" tabindex="0" data-open-property="${escapeHtml(p.id)}">
          <div class="property-media ${safePhoto ? '' : 'is-broken'}">
            ${safePhoto ? `<img data-photo src="${escapeHtml(safePhoto)}" alt="${escapeHtml(p.title)}" loading="lazy" />` : ''}
            ${fallbackMarkup()}
            <div class="media-badges">
              <span class="media-badge light">₹0 Brokerage</span>
              ${p.verifiedOwner ? `<span class="media-badge verified">✓ Owner</span>` : `<span class="media-badge self">Self-Listed</span>`}
              ${flagCount > 0 ? `<span class="media-badge flagged" title="Reported by tenants">⚑ Flagged (${flagCount})</span>` : ''}
            </div>
            ${p.status === 'Occupied' ? `<div class="occupied-overlay"><span>Occupied</span></div>` : ''}
            ${reqBadge ? `<div class="media-status-bottom">${reqBadge}</div>` : ''}
          </div>
          <div class="card-head">
            <h3 class="card-locality">${escapeHtml(p.locality)}, ${escapeHtml(p.pincode)}</h3>
            <span class="bhk-tag">${escapeHtml(p.bhk)}</span>
          </div>
          <p class="card-meta">${escapeHtml(p.title)} · ${escapeHtml(p.areaSqft)} sq.ft · ${escapeHtml(p.furnishing)}</p>
          <div class="card-rules">
            ${rules.family ? `<span class="rule-tag">Family</span>` : ''}
            ${rules.bachelors ? `<span class="rule-tag blue">Bachelors OK</span>` : ''}
            ${rules.pets ? `<span class="rule-tag amber">Pets OK</span>` : ''}
            ${rules.vegOnly ? `<span class="rule-tag green">Pure Veg</span>` : ''}
            ${features.nearMetro ? `<span class="rule-tag">Near Metro</span>` : ''}
          </div>
          <div class="card-price-row">
            <div class="card-rent">${formatINR(p.rent)}<span>/mo</span></div>
            <span class="card-deposit">Deposit ${formatINR(p.deposit)}</span>
          </div>
        </article>
      `;
    })
    .join('');

  attachPhotoFallbacks(grid);
  updateLoadMoreUI();
}

function resetAllFilters() {
  document.getElementById('search-area').value = '';
  document.getElementById('search-pincode').value = '';
  document.getElementById('search-bhk').value = 'ALL';
  document.getElementById('search-profile').value = 'ALL';
  document.getElementById('sort-select').value = 'featured';
  activeCategory = 'ALL';
  renderCategoryChips();
  if (supa) loadPublicListings({ reset: true });
  else renderListings();
}

// ==========================================================================
// Property Detail Modal
// ==========================================================================

function openPropertyDetail(id) {
  if (!currentUser) {
    pendingPropertyId = id;
    openAuthModalForRole('tenant');
    showToast('Please sign in or create a Tenant account to view full property details.', 'info');
    return;
  }
  if (currentUser.role === 'landlord') {
    pendingSwitchRole = 'tenant';
    openRoleNotice('You are logged in as an Owner. Please log out first and sign in as a Tenant to view property details.');
    return;
  }

  const p = listings.find((x) => x.id === id);
  if (!p) return;

  selectedPropertyId = id;
  const myReq = getTenantRequestForProperty(p.id);
  const visStatus = myReq ? tenantVisibleStatus(myReq.status) : null;
  const unlocked = visStatus === 'Accepted' ? getUnlockedContact(p) : null;
  const safePhoto = sanitizePhotoUrl(p.photo);
  const rules = p.rules || {};
  const features = p.features || {};

  let actionArea = '';
  if (visStatus === 'Accepted' && unlocked) {
    actionArea = `
      <div class="unlocked-box">
        <div class="unlocked-title">✓ Owner Accepted — Contact Unlocked</div>
        <strong>${escapeHtml(p.ownerName)}</strong>
        <div class="contact-link-row">
          <a class="contact-link" href="mailto:${escapeHtml(unlocked.ownerEmail)}">${escapeHtml(unlocked.ownerEmail)}</a>
          <button type="button" class="copy-mini" data-copy="${escapeHtml(unlocked.ownerEmail)}">Copy</button>
        </div>
        <div class="contact-link-row">
          <a class="contact-link" href="tel:${escapeHtml(unlocked.ownerPhone.replace(/\s+/g, ''))}">${escapeHtml(unlocked.ownerPhone)}</a>
          <button type="button" class="copy-mini" data-copy="${escapeHtml(unlocked.ownerPhone)}">Copy</button>
        </div>
      </div>
    `;
  } else if (visStatus === 'Pending') {
    actionArea = `
      <button type="button" disabled class="btn btn-block" style="background:var(--amber-bg); color:var(--amber-ink); border-color:var(--amber-border);">
        ⏳ Visit Request Pending Review
      </button>
      <p class="helper-note">Once ${escapeHtml(p.ownerName)} accepts, contact details appear here &amp; in My Requests.</p>
    `;
  } else if (visStatus === 'Declined' || visStatus === 'Closed') {
    actionArea = `
      <div class="notice-box error" style="margin-bottom:10px;">
        <span>This visit request is closed and cannot be resubmitted.</span>
      </div>
      <button type="button" disabled class="btn btn-outline btn-block">Request ${escapeHtml(visStatus)}</button>
    `;
  } else if (p.status === 'Occupied') {
    actionArea = `
      <button type="button" disabled class="btn btn-outline btn-block">Currently Occupied — Visits Closed</button>
    `;
  } else {
    actionArea = `
      <button type="button" class="btn btn-primary btn-block" data-visit-property="${escapeHtml(p.id)}">
        Submit Visit Request
      </button>
      <p class="helper-note">Email-only login · Takes 30 seconds · Zero OTP</p>
    `;
  }

  const content = document.getElementById('detail-content');
  content.innerHTML = `
    <div>
      <div class="detail-badges">
        <span class="rule-tag green">Brokerage = ₹0</span>
        <span class="rule-tag">${escapeHtml(p.bhk)} · ${escapeHtml(p.areaSqft)} sq.ft</span>
        <span class="rule-tag">${escapeHtml(p.furnishing)}</span>
        ${features.nearMetro ? `<span class="rule-tag blue">Near Metro</span>` : ''}
        ${features.newlyRenovated ? `<span class="rule-tag amber">Newly Renovated</span>` : ''}
        ${p.status === 'Occupied' ? `<span class="status-badge declined">Occupied</span>` : ''}
      </div>
      <h2 class="detail-title">${escapeHtml(p.title)}</h2>
      <p class="detail-sub">${escapeHtml(p.locality)} — ${escapeHtml(p.pincode)} · Available: <strong style="color:var(--ink);">${escapeHtml(p.availableFrom)}</strong></p>
    </div>

    <div class="detail-photo ${safePhoto ? '' : 'is-broken'}">
      ${safePhoto ? `<img data-photo src="${escapeHtml(safePhoto)}" alt="${escapeHtml(p.title)}" />` : ''}
      ${fallbackMarkup()}
    </div>

    <div class="detail-layout">
      <div>
        <h4 style="margin:0 0 8px; font-size:1rem; font-weight:800;">About this home</h4>
        <p style="margin:0; font-size:0.875rem; color:var(--ink-secondary); line-height:1.65;">${escapeHtml(p.description)}</p>
        <div class="detail-section">
          <h4>Society Rules &amp; Preferences</h4>
          <div class="rules-grid">
            <div class="rule-box"><span>Families</span><strong class="${rules.family ? 'yes' : 'no'}">${rules.family ? 'Allowed' : 'No'}</strong></div>
            <div class="rule-box"><span>Working Pros</span><strong class="${(rules.workingProfessionals ?? rules.bachelors) ? 'yes' : 'no'}">${(rules.workingProfessionals ?? rules.bachelors) ? 'Welcome' : 'No'}</strong></div>
            <div class="rule-box"><span>Bachelors</span><strong class="${rules.bachelors ? 'yes' : 'no'}">${rules.bachelors ? 'Welcome' : 'Not Allowed'}</strong></div>
            <div class="rule-box"><span>Pets</span><strong class="${rules.pets ? 'yes' : 'no'}">${rules.pets ? 'Allowed' : 'Not Allowed'}</strong></div>
            <div class="rule-box"><span>Food</span><strong>${rules.vegOnly ? 'Pure Veg' : 'No Restriction'}</strong></div>
            <div class="rule-box"><span>Gated Society</span><strong>${features.gatedSociety ? 'Yes' : 'Standalone'}</strong></div>
          </div>
        </div>
        <div class="detail-section">
          <div class="notice-box brand">
            <span><strong>Direct Owner Privacy Shield:</strong> Owner phone and email stay hidden until your visit request is accepted.</span>
          </div>
        </div>
      </div>

      <aside class="price-card">
        <div class="price-card-top">
          <div class="price-big">${formatINR(p.rent)}<span>/month</span></div>
          <span class="rule-tag green">₹0 Brokerage</span>
        </div>
        <div class="price-breakdown">
          <div class="price-row"><span>Security Deposit</span><strong>${formatINR(p.deposit)}</strong></div>
          <div class="price-row"><span>Monthly Maintenance</span><strong>${formatINR(p.maintenance)}</strong></div>
          <div class="price-row"><span>Brokerage Fee</span><strong style="color:var(--brand-dark);">₹0 (Free)</strong></div>
        </div>
        ${actionArea}
        <div class="flag-divider">
          ${(() => {
            const myFlag = getMyFlagForProperty(p.id);
            const totalFlags = getFlagCountForProperty(p.id);
            const countNote = totalFlags > 0
              ? `<p class="helper-note" style="color:var(--danger-ink); margin-bottom:8px;">⚑ ${totalFlags} ${totalFlags === 1 ? 'tenant has' : 'tenants have'} flagged this listing.</p>`
              : '';
            if (myFlag) {
              return `
                ${countNote}
                <button type="button" disabled class="flag-btn">
                  <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                    <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path>
                    <line x1="4" y1="22" x2="4" y2="15" stroke="currentColor" stroke-width="2"></line>
                  </svg>
                  <span>Flagged by You</span>
                </button>
                <p class="helper-note">Reason: ${escapeHtml(myFlag.reason)}</p>
              `;
            }
            return `
              ${countNote}
              <button type="button" class="flag-btn" data-flag-property="${escapeHtml(p.id)}">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"></path>
                  <line x1="4" y1="22" x2="4" y2="15"></line>
                </svg>
                <span>Red Flag / Report Listing</span>
              </button>
              <p class="helper-note">Broker listed or no longer vacant? Flag anonymously.</p>
            `;
          })()}
        </div>
      </aside>
    </div>
  `;

  attachPhotoFallbacks(content);
  openModal('modal-detail');
}

// ==========================================================================
// Red-Flag / Report Listing Workflow (Broker listed, no longer vacant, etc.)
// ==========================================================================

function openFlagModal(propId) {
  if (!currentUser) {
    closeModal('modal-detail');
    pendingPropertyId = propId;
    openAuthModalForRole('tenant');
    return;
  }
  if (currentUser.role !== 'tenant') {
    showToast('Only tenants can flag listings.', 'error');
    return;
  }
  const p = listings.find((x) => x.id === propId);
  if (!p) return;
  if (getMyFlagForProperty(p.id)) {
    showToast('You have already flagged this listing.', 'info');
    return;
  }

  flagPropertyId = propId;
  document.getElementById('flag-property-subtitle').textContent = `${p.title} · ${p.locality}`;
  document.getElementById('flag-note').value = '';
  document.getElementById('flag-error').classList.add('hidden');
  const firstRadio = document.querySelector('input[name="flag-reason"]');
  if (firstRadio) firstRadio.checked = true;

  closeModal('modal-detail');
  openModal('modal-flag');
}

async function handleSubmitFlag(e) {
  e.preventDefault();
  const errBox = document.getElementById('flag-error');
  const submitBtn = document.getElementById('flag-submit-btn');
  const p = listings.find((x) => x.id === flagPropertyId);
  if (!p || !currentUser || currentUser.role !== 'tenant') return;

  if (getMyFlagForProperty(p.id)) {
    errBox.textContent = 'You have already flagged this listing.';
    errBox.classList.remove('hidden');
    return;
  }

  const reason = document.querySelector('input[name="flag-reason"]:checked')?.value || 'Other';
  const note = document.getElementById('flag-note').value.trim().slice(0, 300);
  submitBtn.disabled = true;
  errBox.classList.add('hidden');

  try {
    if (supa) {
      const { error } = await supa.from('listing_flags').insert({
        property_id: p.id,
        reporter_id: currentUser.id,
        reporter_email: currentUser.email,
        reason,
        note,
      });
      if (error) {
        if (error.message && error.message.toLowerCase().includes('listing_flags')) {
          errBox.textContent = 'Flagging table is not enabled in Supabase yet. Run supabase/switch_to_clerk_auth.sql in SQL Editor.';
        } else if (error.code === '23505') {
          errBox.textContent = 'You have already flagged this listing.';
        } else {
          errBox.textContent = error.message;
        }
        errBox.classList.remove('hidden');
        return;
      }
      await Promise.all([refreshFlagCounts(), refreshTenantData()]);
    } else {
      flags.unshift({
        id: 'flag-' + Date.now(),
        propertyId: p.id,
        reporterId: currentUser.id,
        reporterEmail: currentUser.email,
        reason,
        note,
        createdAt: 'Just now',
      });
      saveLocal(KEYS.FLAGS, flags);
    }

    const totalNow = getFlagCountForProperty(p.id);
    flagPropertyId = null;
    closeModal('modal-flag');
    renderListings();
    showToast(
      totalNow > REVIEW_FLAG_THRESHOLD
        ? `Flag submitted. This listing has exceeded ${REVIEW_FLAG_THRESHOLD} unique flags and is queued for manual moderation review.`
        : 'Listing flagged for review. Thank you for keeping Owner2Tenant clean.',
      'success'
    );
  } finally {
    submitBtn.disabled = false;
  }
}

// ==========================================================================
// Red-Flag / Report Tenant Profile (Owners)
// ==========================================================================

function openFlagTenantModal(tenantId, tenantName, tenantEmail) {
  if (!currentUser || currentUser.role !== 'landlord') {
    showToast('Only owners can flag tenant profiles.', 'error');
    return;
  }
  if (!tenantId) {
    showToast('Tenant profile ID is unavailable for this request.', 'error');
    return;
  }
  if (getMyFlagForTenant(tenantId)) {
    showToast('You have already flagged this tenant profile.', 'info');
    return;
  }

  flagTenantTarget = {
    tenantId,
    tenantName: tenantName || 'Tenant',
    tenantEmail: tenantEmail || '',
  };
  document.getElementById('flag-tenant-subtitle').textContent = tenantEmail
    ? `${flagTenantTarget.tenantName} (${tenantEmail})`
    : flagTenantTarget.tenantName;
  document.getElementById('flag-tenant-note').value = '';
  document.getElementById('flag-tenant-error').classList.add('hidden');
  const firstRadio = document.querySelector('input[name="flag-tenant-reason"]');
  if (firstRadio) firstRadio.checked = true;

  openModal('modal-flag-tenant');
}

async function handleSubmitTenantFlag(e) {
  e.preventDefault();
  const errBox = document.getElementById('flag-tenant-error');
  const submitBtn = document.getElementById('flag-tenant-submit-btn');
  if (!flagTenantTarget || !currentUser || currentUser.role !== 'landlord') return;

  const { tenantId } = flagTenantTarget;
  if (getMyFlagForTenant(tenantId)) {
    errBox.textContent = 'You have already flagged this tenant profile.';
    errBox.classList.remove('hidden');
    return;
  }

  const reason = document.querySelector('input[name="flag-tenant-reason"]:checked')?.value || 'Other';
  const note = document.getElementById('flag-tenant-note').value.trim().slice(0, 300);
  submitBtn.disabled = true;
  errBox.classList.add('hidden');

  try {
    if (supa) {
      const { error } = await supa.from('tenant_flags').insert({
        tenant_id: tenantId,
        reporter_id: currentUser.id,
        reporter_email: currentUser.email,
        reason,
        note,
      });
      if (error) {
        const msg = String(error.message || '').toLowerCase();
        if (msg.includes('tenant_flags') && (msg.includes('does not exist') || msg.includes('schema cache'))) {
          errBox.textContent = 'Tenant flagging is not enabled yet. Run supabase/patch_security_hardening.sql in Supabase SQL Editor.';
        } else if (error.code === '23505') {
          errBox.textContent = 'You have already flagged this tenant profile.';
        } else {
          errBox.textContent = error.message;
        }
        errBox.classList.remove('hidden');
        return;
      }
      await refreshOwnerData();
    } else {
      tenantFlags.unshift({
        id: 'tflag-' + Date.now(),
        tenantId,
        reporterId: currentUser.id,
        reporterEmail: currentUser.email,
        reason,
        note,
        createdAt: 'Just now',
      });
      saveLocal(KEYS.TENANT_FLAGS, tenantFlags);
    }

    const totalNow = getFlagCountForTenant(tenantId);
    flagTenantTarget = null;
    closeModal('modal-flag-tenant');
    renderLandlordInbox();
    updateBadges();
    showToast(
      totalNow > REVIEW_FLAG_THRESHOLD
        ? `Flag submitted. This tenant profile has exceeded ${REVIEW_FLAG_THRESHOLD} unique flags and is queued for manual moderation review.`
        : 'Tenant profile flagged for review. Thank you for keeping Owner2Tenant clean.',
      'success'
    );
  } finally {
    submitBtn.disabled = false;
  }
}

// ==========================================================================
// Visit Request Workflow (Enforces Society Profile Rules + Spam Blocking)
// ==========================================================================

function openVisitRequestModal(propId) {
  if (!currentUser) {
    closeModal('modal-detail');
    pendingPropertyId = propId;
    openAuthModalForRole('tenant');
    return;
  }
  if (currentUser.role === 'landlord') {
    closeModal('modal-detail');
    pendingSwitchRole = 'tenant';
    openRoleNotice('Log out of Owner mode to request visits as a Tenant.');
    return;
  }

  const p = listings.find((x) => x.id === propId);
  if (!p) return;

  if (p.status === 'Occupied') {
    showToast('This property is occupied and not accepting visit requests.', 'error');
    return;
  }
  if (getTenantRequestForProperty(p.id)) {
    showToast('You already have a request on record for this property.', 'info');
    return;
  }

  // Disable disallowed occupant profiles based on property rules
  const profileSelect = document.getElementById('vr-profile');
  const options = ['Family', 'Working Professionals', 'Bachelors', 'Students'];
  let firstAllowed = null;
  profileSelect.innerHTML = options
    .map((opt) => {
      const allowed = isProfileAllowedForProperty(opt, p);
      if (allowed && !firstAllowed) firstAllowed = opt;
      return `<option value="${opt}" ${allowed ? '' : 'disabled'}>${opt}${allowed ? '' : ' (Not allowed)'}</option>`;
    })
    .join('');

  if (!firstAllowed) {
    showToast('No occupant profiles are currently enabled for this listing.', 'error');
    return;
  }
  profileSelect.value = firstAllowed;

  selectedPropertyId = propId;
  document.getElementById('visit-property-subtitle').textContent = `${p.title} · ${p.locality}`;
  document.getElementById('vr-budget-label').textContent =
    `I confirm my budget matches ${formatINR(p.rent)}/month rent + ${formatINR(p.deposit)} security deposit.`;
  document.getElementById('vr-note').value = '';
  document.getElementById('vr-budget-check').checked = false;
  document.getElementById('vr-error').classList.add('hidden');

  closeModal('modal-detail');
  openModal('modal-visit');
}

async function handleSubmitVisitRequest(e) {
  e.preventDefault();
  const errBox = document.getElementById('vr-error');
  const submitBtn = document.getElementById('vr-submit-btn');
  const p = listings.find((x) => x.id === selectedPropertyId);
  if (!p || !currentUser || currentUser.role !== 'tenant') return;

  if (p.status === 'Occupied') {
    errBox.textContent = 'This flat is occupied and no longer accepting visits.';
    errBox.classList.remove('hidden');
    return;
  }
  if (getTenantRequestForProperty(p.id)) {
    errBox.textContent = 'You already have a request on record for this property.';
    errBox.classList.remove('hidden');
    return;
  }

  const profile = document.getElementById('vr-profile').value;
  if (!isProfileAllowedForProperty(profile, p)) {
    errBox.textContent = `This property does not accept ${profile} profiles.`;
    errBox.classList.remove('hidden');
    return;
  }
  if (!document.getElementById('vr-budget-check').checked) {
    errBox.textContent = 'Please confirm that your budget matches the listed rent and deposit.';
    errBox.classList.remove('hidden');
    return;
  }
  const note = document.getElementById('vr-note').value.trim();
  if (note.length < 15) {
    errBox.textContent = 'Please write at least 15 non-space characters in your intro note.';
    errBox.classList.remove('hidden');
    return;
  }

  const timeline = document.getElementById('vr-timeline').value;
  const slot = document.getElementById('vr-slot').value;
  submitBtn.disabled = true;
  errBox.classList.add('hidden');

  try {
    if (supa) {
      const { error } = await supa.from('visit_requests').insert({
        property_id: p.id,
        owner_id: p.ownerId,
        tenant_id: currentUser.id,
        tenant_name: currentUser.name,
        tenant_email: currentUser.email,
        timeline,
        occupant_profile: profile,
        visit_slot: slot,
        budget_confirmed: true,
        intro_note: note,
      });
      if (error) {
        errBox.textContent = error.message;
        errBox.classList.remove('hidden');
        return;
      }
      await refreshTenantData();
    } else {
      const newReq = {
        id: 'req-' + Date.now(),
        propertyId: p.id,
        propertyTitle: p.title,
        propertyLocality: `${p.locality} (${p.pincode})`,
        ownerId: p.ownerId,
        ownerEmail: p.ownerEmail,
        tenantId: currentUser.id,
        tenantName: currentUser.name,
        tenantEmail: currentUser.email,
        timeline,
        profile,
        slot,
        budgetConfirmed: true,
        note,
        status: 'Pending',
        createdAt: 'Just now',
      };
      requests.unshift(newReq);
      saveLocal(KEYS.REQUESTS, requests);

      emailLogs.unshift({
        id: 'em-' + Date.now(),
        to: p.ownerEmail,
        subject: `New Visit Request: ${p.title}`,
        body: `${currentUser.name} (${profile}) requested a visit for ${slot}.`,
        time: 'Just now',
      });
      saveLocal(KEYS.EMAILS, emailLogs);
    }

    closeModal('modal-visit');
    renderListings();
    updateBadges();
    showToast(`Visit Request sent to ${p.ownerName}.`, 'success');
  } finally {
    submitBtn.disabled = false;
  }
}

// ==========================================================================
// Tenant My Requests Drawer (Masks 'Spam' as 'Closed')
// ==========================================================================

function openMyRequestsDrawer() {
  if (currentUser && currentUser.role === 'landlord') {
    pendingSwitchRole = 'tenant';
    openRoleNotice('Log out of Owner mode to view tenant visit requests.');
    return;
  }

  const listEl = document.getElementById('tenant-requests-list');
  const myReqs = getMyTenantRequests();

  if (!currentUser) {
    listEl.innerHTML = `
      <div style="text-align:center; padding:48px 16px;">
        <p style="margin:0 0 16px; font-size:0.875rem; color:var(--ink-muted);">Sign in with your Email ID to track your visit requests.</p>
        <button type="button" id="btn-drawer-login" class="btn btn-primary">Email Sign In</button>
      </div>
    `;
    document.getElementById('btn-drawer-login')?.addEventListener('click', () => {
      closeDrawerRequests();
      openAuthModalForRole('tenant');
    });
  } else if (myReqs.length === 0) {
    listEl.innerHTML = `<div style="text-align:center; padding:48px 16px; font-size:0.875rem; color:var(--ink-muted);">You haven't submitted any visit requests yet.</div>`;
  } else {
    listEl.innerHTML = myReqs
      .map((r) => {
        const prop = listings.find((x) => x.id === r.propertyId);
        const displayStatus = tenantVisibleStatus(r.status);
        const badgeClass = displayStatus === 'Accepted' ? 'accepted' : displayStatus === 'Pending' ? 'pending' : 'declined';
        const unlocked = displayStatus === 'Accepted' ? getUnlockedContact(prop || { id: r.propertyId }) : null;
        return `
          <div class="tenant-req-card">
            <div style="display:flex; justify-content:space-between; align-items:flex-start; gap:8px;">
              <div>
                <h4 style="margin:0; font-size:0.9375rem; font-weight:700;">${escapeHtml(r.propertyTitle)}</h4>
                <p style="margin:2px 0 0; font-size:0.75rem; color:var(--ink-muted);">${escapeHtml(r.propertyLocality)} · ${escapeHtml(r.createdAt)}</p>
              </div>
              <span class="status-badge ${badgeClass}">${escapeHtml(displayStatus)}</span>
            </div>
            <p style="margin:10px 0 0; font-size:0.8125rem; color:var(--ink-secondary); font-style:italic;">"${escapeHtml(r.note)}"</p>
            ${
              unlocked
                ? `
                  <div class="unlocked-box" style="margin-top:12px;">
                    <div class="unlocked-title">Owner Contact Unlocked</div>
                    <strong>${escapeHtml(prop?.ownerName || r.ownerName || 'Owner')}</strong>
                    <div class="contact-link-row">
                      <a class="contact-link" href="mailto:${escapeHtml(unlocked.ownerEmail)}">${escapeHtml(unlocked.ownerEmail)}</a>
                      <button type="button" class="copy-mini" data-copy="${escapeHtml(unlocked.ownerEmail)}">Copy</button>
                    </div>
                    <div class="contact-link-row">
                      <a class="contact-link" href="tel:${escapeHtml(unlocked.ownerPhone.replace(/\s+/g, ''))}">${escapeHtml(unlocked.ownerPhone)}</a>
                      <button type="button" class="copy-mini" data-copy="${escapeHtml(unlocked.ownerPhone)}">Copy</button>
                    </div>
                  </div>
                `
                : ''
            }
          </div>
        `;
      })
      .join('');
  }

  document.getElementById('drawer-requests').classList.remove('hidden');
  syncBodyScroll();
}

// ==========================================================================
// Landlord Dashboard
// ==========================================================================

function syncLandlordFormEmail() {
  const emailInput = document.getElementById('lp-email');
  const phoneInput = document.getElementById('lp-phone');
  if (currentUser && currentUser.role === 'landlord') {
    if (emailInput) emailInput.value = currentUser.email;
    if (phoneInput && !phoneInput.value && currentUser.phone) {
      phoneInput.value = currentUser.phone;
    }
  }
}

function renderLandlordInbox() {
  const container = document.getElementById('landlord-inbox-list');
  if (!container) return;

  const allMine = getMyLandlordRequests();
  const visible = activeInboxFilter === 'ALL' ? allMine : allMine.filter((r) => r.status === activeInboxFilter);

  if (visible.length === 0) {
    container.innerHTML = `
      <div class="empty-state" style="padding:40px 20px;">
        <h3 style="font-size:1rem;">No ${activeInboxFilter === 'ALL' ? '' : activeInboxFilter.toLowerCase() + ' '}visit requests yet</h3>
        <p style="margin-bottom:0;">When a tenant submits a visit request on one of your listings, it appears here.</p>
      </div>
    `;
    return;
  }

  container.innerHTML = visible
    .map((r) => {
      const statusClass = r.status.toLowerCase();
      const tFlagCount = getFlagCountForTenant(r.tenantId);
      const myTenantFlag = getMyFlagForTenant(r.tenantId);
      return `
        <div class="request-card">
          <div class="request-main">
            <div class="request-top">
              <span class="request-name">${escapeHtml(r.tenantName)}</span>
              <span class="request-email">(${escapeHtml(r.tenantEmail)})</span>
              <span class="status-badge ${statusClass}">${escapeHtml(r.status)}</span>
              ${tFlagCount > 0 ? `<span class="tenant-flag-pill" title="Flagged by owners">⚑ Flagged (${tFlagCount})</span>` : ''}
            </div>
            <div class="request-prop">For: ${escapeHtml(r.propertyTitle)} — ${escapeHtml(r.propertyLocality)}</div>
            <div class="request-meta-tags">
              <span class="meta-tag">🗓 ${escapeHtml(r.timeline)}</span>
              <span class="meta-tag">👤 ${escapeHtml(r.profile)}</span>
              <span class="meta-tag blue">⏰ ${escapeHtml(r.slot)}</span>
              <span class="meta-tag green">✓ Budget Confirmed</span>
            </div>
            <p class="request-note">"${escapeHtml(r.note)}"</p>
          </div>
          <div class="request-actions">
            ${
              r.status === 'Pending'
                ? `
                  <button type="button" class="btn btn-primary btn-sm" data-req-action="Accepted" data-req-id="${escapeHtml(r.id)}">Accept &amp; Share Contact</button>
                  <button type="button" class="btn btn-outline btn-sm" data-req-action="Declined" data-req-id="${escapeHtml(r.id)}">Decline</button>
                  <button type="button" class="btn btn-danger-ghost" data-req-action="Spam" data-req-id="${escapeHtml(r.id)}">Report Spam / Broker</button>
                `
                : `<div class="status-done-box">${r.status === 'Accepted' ? '✓ Contact shared with tenant' : 'Request declined'}</div>`
            }
            ${
              myTenantFlag
                ? `<button type="button" disabled class="flag-tenant-btn">⚑ Flagged by You</button>`
                : `<button type="button" class="flag-tenant-btn" data-flag-tenant="${escapeHtml(r.tenantId || '')}" data-flag-tenant-name="${escapeHtml(r.tenantName)}" data-flag-tenant-email="${escapeHtml(r.tenantEmail)}">⚑ Red Flag Tenant</button>`
            }
          </div>
        </div>
      `;
    })
    .join('');
}

async function updateRequestStatus(reqId, newStatus) {
  if (!currentUser || currentUser.role !== 'landlord') return;
  const myReqs = getMyLandlordRequests();
  const req = myReqs.find((r) => r.id === reqId);
  if (!req) {
    showToast('You can only manage requests for your own properties.', 'error');
    return;
  }

  if (supa) {
    const { error } = await supa
      .from('visit_requests')
      .update({ status: newStatus })
      .eq('id', reqId);
    if (error) {
      showToast('Failed to update request: ' + error.message, 'error');
      return;
    }
    // Notifications are generated strictly by server-side Postgres triggers on visit_requests.
    await refreshOwnerData();
  } else {
    const idx = requests.findIndex((r) => r.id === reqId);
    if (idx === -1) return;
    requests[idx].status = newStatus;
    saveLocal(KEYS.REQUESTS, requests);

    if (newStatus === 'Accepted') {
      const prop = listings.find((p) => p.id === req.propertyId);
      const contact = getUnlockedContact(prop);
      emailLogs.unshift({
        id: 'em-' + Date.now(),
        to: req.tenantEmail,
        subject: `Visit Request Accepted: ${req.propertyTitle}`,
        body: `Your visit request was accepted. Contact unlocked: ${contact ? contact.ownerEmail + ' / ' + contact.ownerPhone : 'See app'}.`,
        time: 'Just now',
      });
      saveLocal(KEYS.EMAILS, emailLogs);
    }
  }

  showToast(
    newStatus === 'Accepted'
      ? `Accepted! Contact unlocked for ${req.tenantEmail}.`
      : newStatus === 'Spam'
      ? 'Reported as spam/broker and closed from re-applying.'
      : 'Request declined.',
    newStatus === 'Accepted' ? 'success' : 'info'
  );
  renderLandlordInbox();
  renderLandlordListings();
  renderEmailLogs();
  updateBadges();
}

function handlePhotoFileChange(e) {
  const file = e.target.files?.[0];
  const statusEl = document.getElementById('lp-photo-status');
  uploadedPhotoFile = null;
  uploadedPhotoDataUrl = '';
  if (!file) {
    statusEl.textContent = 'Max 2 MB (JPG, PNG, or WebP).';
    return;
  }
  if (!ALLOWED_IMAGE_TYPES.has(file.type)) {
    e.target.value = '';
    statusEl.textContent = 'Unsupported file type. Choose JPG, PNG, or WebP.';
    return;
  }
  if (file.size > MAX_PHOTO_BYTES) {
    e.target.value = '';
    statusEl.textContent = 'File is larger than 2 MB. Please compress it first.';
    return;
  }
  uploadedPhotoFile = file;
  const reader = new FileReader();
  reader.onload = () => {
    uploadedPhotoDataUrl = typeof reader.result === 'string' ? reader.result : '';
    statusEl.textContent = `Selected photo: ${file.name} (${Math.round(file.size / 1024)} KB)`;
  };
  reader.readAsDataURL(file);
}

// Storage path of a photo this owner uploaded, or '' for external/pasted URLs
function ownedPhotoPath(url) {
  if (!supa || !url || !currentUser) return '';
  const base = supa.storage.from(PHOTO_BUCKET).getPublicUrl('').data.publicUrl.replace(/\/*$/, '/');
  if (!url.startsWith(base)) return '';
  const path = decodeURIComponent(url.slice(base.length).split('?')[0]);
  return path.startsWith(`${currentUser.id}/`) ? path : '';
}

async function removePhotos(paths) {
  try {
    const { data, error } = await supa.storage.from(PHOTO_BUCKET).remove(paths);
    if (error) throw error;
    // Storage reports success with an empty list when nothing was actually deleted
    return (data || []).length > 0;
  } catch (err) {
    reportClientError('photo-delete', err);
    return false;
  }
}

// Returns true only once the owner's photo folder is confirmed empty
async function removeAllPhotos(userId) {
  for (;;) {
    const { data, error } = await supa.storage.from(PHOTO_BUCKET).list(userId, { limit: 100 });
    if (error) {
      reportClientError('photo-list', error);
      return false;
    }
    if (!data || data.length === 0) return true;
    if (!(await removePhotos(data.map((f) => `${userId}/${f.name}`)))) return false;
  }
}

async function handlePublishProperty(e) {
  e.preventDefault();
  const errBox = document.getElementById('lp-error');
  const submitBtn = document.getElementById('lp-submit-btn');
  errBox.classList.add('hidden');

  if (!currentUser || currentUser.role !== 'landlord') {
    switchMode('landlord');
    return;
  }

  const title = document.getElementById('lp-title').value.trim();
  const locality = document.getElementById('lp-locality').value.trim();
  const pincode = document.getElementById('lp-pincode').value.trim();
  const areaSqft = Number(document.getElementById('lp-area').value);
  const rent = Number(document.getElementById('lp-rent').value);
  const deposit = Number(document.getElementById('lp-deposit').value);
  const maintenance = Number(document.getElementById('lp-maintenance').value) || 0;
  const availableFrom = document.getElementById('lp-available').value.trim() || 'Immediate';
  const rawPhotoUrl = document.getElementById('lp-photo').value.trim();
  const ownerPhone = document.getElementById('lp-phone').value.trim();
  const description = document.getElementById('lp-desc').value.trim();

  if (title.length < 5) {
    errBox.textContent = 'Enter a property title (at least 5 characters).';
    errBox.classList.remove('hidden');
    return;
  }
  if (!/^[0-9]{6}$/.test(pincode)) {
    errBox.textContent = 'Enter a valid 6-digit pincode.';
    errBox.classList.remove('hidden');
    return;
  }
  if (rawPhotoUrl && !sanitizePhotoUrl(rawPhotoUrl)) {
    errBox.textContent = 'Photo URL must start with https:// or http://.';
    errBox.classList.remove('hidden');
    return;
  }
  if (!Number.isFinite(areaSqft) || areaSqft < 200) {
    errBox.textContent = 'Carpet area must be at least 200 sq. ft.';
    errBox.classList.remove('hidden');
    return;
  }
  if (!Number.isFinite(rent) || rent < 5000) {
    errBox.textContent = 'Monthly rent must be at least ₹5,000.';
    errBox.classList.remove('hidden');
    return;
  }
  const contactPhone = normalizePhone(ownerPhone);
  if (contactPhone.length < 10 || contactPhone.length > 15) {
    errBox.textContent = 'Enter one valid private phone number (10 to 15 digits).';
    errBox.classList.remove('hidden');
    return;
  }
  if (description.length < 15) {
    errBox.textContent = 'Enter a description of at least 15 characters.';
    errBox.classList.remove('hidden');
    return;
  }

  submitBtn.disabled = true;
  try {
    let finalPhoto = sanitizePhotoUrl(rawPhotoUrl) || uploadedPhotoDataUrl || '';

    if (supa) {
      let uploadedPath = '';
      if (uploadedPhotoFile) {
        const ext = uploadedPhotoFile.name.split('.').pop()?.toLowerCase() || 'jpg';
        const filePath = `${currentUser.id}/${Date.now()}.${ext}`;
        const { error: uploadErr } = await supa.storage
          .from('property-photos')
          .upload(filePath, uploadedPhotoFile, { contentType: uploadedPhotoFile.type });
        if (uploadErr) {
          errBox.textContent = 'Photo upload failed: ' + uploadErr.message;
          errBox.classList.remove('hidden');
          return;
        }
        uploadedPath = filePath;
        const { data: pubData } = supa.storage.from('property-photos').getPublicUrl(filePath);
        finalPhoto = pubData?.publicUrl || '';
      }

      const failPublish = async (err) => {
        if (uploadedPath) await removePhotos([uploadedPath]);
        reportClientError('publish-listing', err);
        errBox.textContent = err?.message || 'Could not publish property.';
        errBox.classList.remove('hidden');
      };

      const { data: insertedProp, error: insertErr } = await supa
        .from('properties')
        .insert({
          owner_id: currentUser.id,
          owner_name: currentUser.name,
          title,
          locality,
          pincode,
          bhk: document.getElementById('lp-bhk').value,
          area_sqft: areaSqft,
          furnishing: document.getElementById('lp-furnishing').value,
          rent,
          deposit: Math.max(0, deposit),
          maintenance: Math.max(0, maintenance),
          available_from: availableFrom,
          photo_url: finalPhoto,
          description,
          rule_family: document.getElementById('rule-family').checked,
          rule_working_professionals: document.getElementById('rule-working').checked,
          rule_bachelors: document.getElementById('rule-bachelors').checked,
          rule_pets: document.getElementById('rule-pets').checked,
          rule_veg_only: document.getElementById('rule-veg').checked,
          feat_near_metro: document.getElementById('feat-metro').checked,
          feat_newly_renovated: document.getElementById('feat-renovated').checked,
          feat_gated_society: document.getElementById('feat-gated').checked,
        })
        .select('id')
        .single();

      if (insertErr || !insertedProp) {
        await failPublish(insertErr);
        return;
      }

      const { error: contactErr } = await supa.from('property_contacts').insert({
        property_id: insertedProp.id,
        owner_id: currentUser.id,
        owner_email: currentUser.email,
        owner_phone: ownerPhone,
      });

      if (contactErr) {
        // Never leave a live listing that has no contact
        const { error: undoErr } = await supa.from('properties').delete().eq('id', insertedProp.id);
        await failPublish(contactErr);
        if (undoErr) {
          errBox.textContent += ' The listing was saved without a contact: delete it from My Listings, then try again.';
          await refreshOwnerData();
          renderLandlordListings();
          updateBadges();
        }
        return;
      }

      await refreshOwnerData();
    } else {
      const id = 'prop-' + Date.now();
      const newProp = {
        id,
        ownerId: currentUser.id,
        title,
        locality,
        pincode,
        bhk: document.getElementById('lp-bhk').value,
        areaSqft,
        furnishing: document.getElementById('lp-furnishing').value,
        rent,
        deposit: Math.max(0, deposit),
        maintenance: Math.max(0, maintenance),
        availableFrom,
        photo: finalPhoto,
        rules: {
          family: document.getElementById('rule-family').checked,
          workingProfessionals: document.getElementById('rule-working').checked,
          bachelors: document.getElementById('rule-bachelors').checked,
          pets: document.getElementById('rule-pets').checked,
          vegOnly: document.getElementById('rule-veg').checked,
        },
        features: {
          nearMetro: document.getElementById('feat-metro').checked,
          newlyRenovated: document.getElementById('feat-renovated').checked,
          gatedSociety: document.getElementById('feat-gated').checked,
        },
        description,
        ownerName: currentUser.name,
        ownerEmail: currentUser.email,
        status: 'Available',
        verifiedOwner: false,
      };
      listings.unshift(newProp);
      contactsByProperty[id] = { ownerEmail: currentUser.email, ownerPhone };
      saveLocal(KEYS.LISTINGS, listings);
      saveLocal(KEYS.CONTACTS, contactsByProperty);
    }

    uploadedPhotoFile = null;
    uploadedPhotoDataUrl = '';
    document.getElementById('list-property-form').reset();
    document.getElementById('lp-photo-status').textContent = 'Max 2 MB (JPG, PNG, or WebP).';
    syncLandlordFormEmail();
    updateBadges();
    renderLandlordListings();
    showToast(`"${title}" is now live (Self-Listed, ₹0 brokerage).`, 'success');
    switchLandlordSubtab('listings');
  } finally {
    submitBtn.disabled = false;
  }
}

function renderLandlordListings() {
  const grid = document.getElementById('landlord-listings-grid');
  if (!grid) return;

  const myListings = getMyOwnedListings();

  if (myListings.length === 0) {
    grid.innerHTML = `
      <div class="empty-state" style="grid-column: 1 / -1; padding:44px 20px;">
        <h3 style="font-size:1rem;">You haven't published any listings yet</h3>
        <p>Click "List Your House" to publish your first ₹0 brokerage flat.</p>
        <button type="button" class="btn btn-primary btn-sm" id="btn-empty-add-listing">+ List Your House</button>
      </div>
    `;
    document.getElementById('btn-empty-add-listing')?.addEventListener('click', () => switchLandlordSubtab('list'));
    return;
  }

  grid.innerHTML = myListings
    .map((p) => {
      const safePhoto = sanitizePhotoUrl(p.photo);
      const isOccupied = p.status === 'Occupied';
      const pendingForFlat = requests.filter((r) => r.propertyId === p.id && r.status === 'Pending').length;
      return `
        <div class="manage-card ${isOccupied ? 'is-occupied-draft' : ''}">
          <div class="manage-media property-media ${safePhoto ? '' : 'is-broken'}" style="border:0; border-radius:0; margin:0;">
            ${safePhoto ? `<img data-photo src="${escapeHtml(safePhoto)}" alt="${escapeHtml(p.title)}" />` : ''}
            ${fallbackMarkup()}
            <div class="media-badges">
              <span class="media-badge ${isOccupied ? 'self' : 'verified'}">${isOccupied ? 'Occupied · Hidden' : 'Available'}</span>
              ${pendingForFlat > 0 ? `<span class="media-badge light">${pendingForFlat} Pending</span>` : ''}
            </div>
          </div>
          <div class="manage-body">
            <div>
              <h4 class="manage-title">${escapeHtml(p.title)}</h4>
              <p class="manage-sub">${escapeHtml(p.locality)} (${escapeHtml(p.pincode)}) · ${escapeHtml(p.bhk)} · ${p.verifiedOwner ? 'Verified' : 'Self-Listed'}</p>
              <div class="manage-rent">${formatINR(p.rent)}/mo</div>
            </div>
            <label class="occupied-checkbox-row ${isOccupied ? 'is-occupied' : ''}">
              <input type="checkbox" ${isOccupied ? 'checked' : ''} data-occupied-checkbox="${escapeHtml(p.id)}" />
              <span class="occupied-checkbox-copy">
                <span class="occupied-checkbox-title">Occupied</span>
                <span class="occupied-checkbox-hint">${isOccupied ? 'Hidden from search across all devices — uncheck to re-list.' : 'Check to hide from tenant search (keeps your listing & history saved).'}</span>
              </span>
            </label>
            <div class="manage-actions">
              <button type="button" class="btn btn-danger-ghost flex-1" data-delete-prop="${escapeHtml(p.id)}">Delete Listing</button>
            </div>
          </div>
        </div>
      `;
    })
    .join('');

  attachPhotoFallbacks(grid);
}

async function handleToggleOccupiedCheckbox(id, isNowOccupied, checkboxEl) {
  if (!currentUser || currentUser.role !== 'landlord') return;
  const prop = getMyOwnedListings().find((p) => p.id === id);
  if (!prop) {
    showToast('You can only update your own listings.', 'error');
    if (checkboxEl) checkboxEl.checked = !isNowOccupied;
    return;
  }

  const nextStatus = isNowOccupied ? 'Occupied' : 'Available';
  if (checkboxEl) checkboxEl.disabled = true;

  try {
    if (supa) {
      const { error } = await supa
        .from('properties')
        .update({ status: nextStatus })
        .eq('id', id);
      if (error) {
        showToast('Could not update listing status: ' + error.message, 'error');
        if (checkboxEl) checkboxEl.checked = !isNowOccupied;
        return;
      }
      await refreshOwnerData();
    } else {
      prop.status = nextStatus;
      saveLocal(KEYS.LISTINGS, listings);
    }

    renderLandlordListings();
    renderLandlordInbox();
    updateBadges();
    showToast(
      isNowOccupied
        ? 'Marked Occupied — hidden from tenant search while keeping your listing and history saved.'
        : 'Listing is now Available and visible in tenant search again.',
      isNowOccupied ? 'info' : 'success'
    );
  } finally {
    if (checkboxEl) checkboxEl.disabled = false;
  }
}

function deleteListing(id) {
  const prop = getMyOwnedListings().find((p) => p.id === id);
  if (!prop) {
    showToast('You can only delete your own listings.', 'error');
    return;
  }
  openConfirmModal(
    'Delete Listing',
    `Permanently remove "${prop.title}"? This will also remove pending visit requests for it.`,
    'Delete Listing',
    async () => {
      let photoLeft = false;
      if (supa) {
        const { error } = await supa.from('properties').delete().eq('id', id);
        if (error) {
          showToast('Delete failed: ' + error.message, 'error');
          return;
        }
        const photoPath = ownedPhotoPath(prop.photo);
        const stillUsed = ownerListings.some((p) => p.id !== id && p.photo === prop.photo);
        if (photoPath && !stillUsed) photoLeft = !(await removePhotos([photoPath]));
        await refreshOwnerData();
      } else {
        listings = listings.filter((p) => p.id !== id);
        requests = requests.filter((r) => r.propertyId !== id);
        flags = flags.filter((f) => f.propertyId !== id);
        delete contactsByProperty[id];
        saveLocal(KEYS.LISTINGS, listings);
        saveLocal(KEYS.REQUESTS, requests);
        saveLocal(KEYS.FLAGS, flags);
        saveLocal(KEYS.CONTACTS, contactsByProperty);
      }
      renderLandlordListings();
      renderLandlordInbox();
      updateBadges();
      showToast(
        photoLeft
          ? 'Listing removed, but its photo could not be deleted. Email flatconnectio@gmail.com to have it removed.'
          : 'Listing removed.',
        photoLeft ? 'error' : 'info'
      );
    }
  );
}

// ==========================================================================
// Scoped In-App Notifications & Self-Service Account Deletion
// ==========================================================================

function renderEmailLogs() {
  const inlineEl = document.getElementById('email-log-list');
  const modalEl = document.getElementById('modal-email-log-list');
  const deleteBox = document.getElementById('modal-delete-account-box');
  if (deleteBox) deleteBox.classList.toggle('hidden', !currentUser);

  let html = '';
  if (!currentUser) {
    html = `
      <div style="text-align:center; padding:36px 16px;">
        <p style="margin:0 0 14px; font-size:0.875rem; color:var(--ink-muted);">Notifications are private. Sign in to view alerts for your account.</p>
        <button type="button" id="btn-email-modal-login" class="btn btn-primary btn-sm">Sign In</button>
      </div>
    `;
  } else {
    const mine = getMyEmailLogs();
    html = mine.length === 0
      ? `<div style="text-align:center; padding:36px 16px; font-size:0.875rem; color:var(--ink-muted);">No notifications for <strong>${escapeHtml(currentUser.email)}</strong> yet.</div>`
      : mine.map((em) => `
          <div class="email-card">
            <div class="email-avatar" aria-hidden="true">🔔</div>
            <div class="email-content">
              <div class="email-meta">
                <span class="email-to">To: ${escapeHtml(em.to)}</span>
                <span class="email-time">${escapeHtml(em.time)}</span>
              </div>
              <div class="email-subject">${escapeHtml(em.subject)}</div>
              <p class="email-body">${escapeHtml(em.body)}</p>
            </div>
          </div>
        `).join('');
  }

  if (inlineEl) inlineEl.innerHTML = html;
  if (modalEl) modalEl.innerHTML = html;
  document.getElementById('btn-email-modal-login')?.addEventListener('click', () => {
    closeModal('modal-email-log');
    openAuthModalForRole(activeMode === 'landlord' ? 'landlord' : 'tenant');
  });
}

function handleDeleteAccount() {
  if (!currentUser) return;
  openConfirmModal(
    'Delete My Account & Data',
    'Permanently delete your Owner2Tenant profile along with all your listings, contacts, visit requests, and notifications? This cannot be undone (and is paused while a moderation review is open).',
    'Delete Permanently',
    async () => {
      try {
        if (supa) {
          const { error } = await supa.from('profiles').delete().eq('id', currentUser.id);
          if (error) {
            showToast(error.message || 'Could not delete account right now.', 'error');
            return;
          }
          // Needs the session, so it must run before the sign-in identity is deleted
          const photosDeleted = currentUser.role !== 'landlord' || (await removeAllPhotos(currentUser.id));
          let clerkDeleted = false;
          if (isClerkConfigured && clerkInstance?.user) {
            try {
              await clerkInstance.user.delete();
              clerkDeleted = true;
            } catch {
              try {
                await signOutClerk();
              } catch {}
            }
          } else {
            try {
              await supa.auth.signOut();
            } catch {}
          }
          closeModal('modal-email-log');
          currentUser = null;
          ownerListings = [];
          contactsByProperty = {};
          requests = [];
          emailLogs = [];
          flags = [];
          tenantFlags = [];
          tenantFlagCountsById = {};
          renderAuthNav();
          await loadPublicListings({ reset: true });
          switchMode('tenant');
          updateBadges();
          showToast(
            clerkDeleted
              ? 'Your account and Owner2Tenant data have been deleted.'
              : 'Your Owner2Tenant data was deleted. Email flatconnectio@gmail.com if you also want your sign-in identity removed.',
            'info'
          );
          if (!photosDeleted) {
            showToast('Some uploaded photos could not be deleted. Email flatconnectio@gmail.com to have them removed.', 'error');
          }
        } else {
          const uid = currentUser.id;
          const ownedIds = new Set(listings.filter((p) => p.ownerId === uid).map((p) => p.id));
          accounts = accounts.filter((a) => a.id !== uid);
          listings = listings.filter((p) => p.ownerId !== uid);
          requests = requests.filter((r) => r.tenantId !== uid && r.ownerId !== uid && !ownedIds.has(r.propertyId));
          flags = flags.filter((f) => f.reporterId !== uid && !ownedIds.has(f.propertyId));
          tenantFlags = tenantFlags.filter((f) => f.reporterId !== uid && f.tenantId !== uid);
          ownedIds.forEach((oid) => delete contactsByProperty[oid]);
          saveLocal(KEYS.ACCOUNTS, accounts);
          saveLocal(KEYS.LISTINGS, listings);
          saveLocal(KEYS.REQUESTS, requests);
          saveLocal(KEYS.FLAGS, flags);
          saveLocal(KEYS.TENANT_FLAGS, tenantFlags);
          saveLocal(KEYS.CONTACTS, contactsByProperty);
          localStorage.removeItem(KEYS.USER);
          currentUser = null;
          closeModal('modal-email-log');
          renderAuthNav();
          switchMode('tenant');
          renderListings();
          updateBadges();
          showToast('Your local account and data have been deleted.', 'info');
        }
      } catch (err) {
        reportClientError('delete-account', err);
        showToast('Could not delete account: ' + (err?.message || 'Unknown error'), 'error');
      }
    }
  );
}

function clearLocalBrowserData() {
  if (!localDemo) return;
  openConfirmModal(
    'Clear Local Data',
    'Remove all locally saved accounts, listings, requests, and notifications from this browser?',
    'Clear Data',
    () => {
      Object.values(KEYS).forEach((k) => localStorage.removeItem(k));
      listings = [];
      ownerListings = [];
      contactsByProperty = {};
      requests = [];
      emailLogs = [];
      flags = [];
      flagCountsByProperty = {};
      tenantFlags = [];
      tenantFlagCountsById = {};
      bannedIdentifiers = [];
      accounts = [];
      currentUser = null;
      renderAuthNav();
      resetAllFilters();
      switchMode('tenant');
      showToast('Local browser data cleared.', 'info');
    }
  );
}

// ==========================================================================
// Event Binding & Boot
// ==========================================================================

function triggerListingsSearch() {
  if (supa) loadPublicListings({ reset: true });
  else renderListings();
}

function debouncedListingsSearch() {
  if (!supa) {
    renderListings();
    return;
  }
  clearTimeout(searchDebounceTimer);
  searchDebounceTimer = setTimeout(() => loadPublicListings({ reset: true }), 260);
}

function bindEvents() {
  document.getElementById('brand-home-btn')?.addEventListener('click', () => switchMode('tenant'));
  document.getElementById('nav-tab-tenant')?.addEventListener('click', () => switchMode('tenant'));
  document.getElementById('nav-tab-landlord')?.addEventListener('click', () => switchMode('landlord'));

  const openNotifications = async () => {
    renderEmailLogs();
    openModal('modal-email-log');
    if (supa && currentUser) {
      await refreshNotifications();
      renderEmailLogs();
      updateBadges();
    }
  };
  document.getElementById('btn-open-email-log')?.addEventListener('click', openNotifications);
  document.getElementById('btn-mobile-emails')?.addEventListener('click', openNotifications);
  document.getElementById('btn-delete-account')?.addEventListener('click', handleDeleteAccount);
  document.getElementById('btn-owner-delete-account')?.addEventListener('click', handleDeleteAccount);

  document.getElementById('btn-my-requests')?.addEventListener('click', openMyRequestsDrawer);
  document.getElementById('btn-mobile-requests')?.addEventListener('click', openMyRequestsDrawer);
  document.getElementById('btn-close-drawer')?.addEventListener('click', closeDrawerRequests);

  document.getElementById('tenant-search-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    clearTimeout(searchDebounceTimer);
    triggerListingsSearch();
  });
  ['search-bhk', 'search-profile', 'sort-select'].forEach((id) => {
    document.getElementById(id)?.addEventListener('change', triggerListingsSearch);
  });
  document.getElementById('search-area')?.addEventListener('input', debouncedListingsSearch);
  document.getElementById('search-pincode')?.addEventListener('input', (e) => {
    e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
    debouncedListingsSearch();
  });
  document.getElementById('btn-reset-filters')?.addEventListener('click', resetAllFilters);
  document.getElementById('btn-load-more')?.addEventListener('click', () => {
    if (supa && hasMoreListings && !isLoadingListings) loadPublicListings({ reset: false });
  });

  document.getElementById('popular-localities')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-pincode]');
    if (!btn) return;
    document.getElementById('search-area').value = btn.dataset.area || '';
    document.getElementById('search-pincode').value = btn.dataset.pincode || '';
    triggerListingsSearch();
  });
  document.getElementById('category-chips')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-category]');
    if (!btn) return;
    activeCategory = btn.dataset.category;
    renderCategoryChips();
    triggerListingsSearch();
  });

  document.getElementById('listings-grid')?.addEventListener('click', (e) => {
    const card = e.target.closest('[data-open-property]');
    if (card) openPropertyDetail(card.dataset.openProperty);
  });
  document.getElementById('listings-grid')?.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const card = e.target.closest('[data-open-property]');
    if (!card) return;
    e.preventDefault();
    openPropertyDetail(card.dataset.openProperty);
  });

  const handleCopyClick = (e) => {
    const copyBtn = e.target.closest('[data-copy]');
    if (!copyBtn) return;
    navigator.clipboard?.writeText(copyBtn.dataset.copy).then(
      () => showToast('Copied to clipboard.', 'success'),
      () => showToast('Copy not supported here.', 'info')
    );
  };
  document.getElementById('detail-content')?.addEventListener('click', (e) => {
    const visitBtn = e.target.closest('[data-visit-property]');
    if (visitBtn) {
      openVisitRequestModal(visitBtn.dataset.visitProperty);
      return;
    }
    const flagBtn = e.target.closest('[data-flag-property]');
    if (flagBtn) {
      openFlagModal(flagBtn.dataset.flagProperty);
      return;
    }
    handleCopyClick(e);
  });
  document.getElementById('tenant-requests-list')?.addEventListener('click', handleCopyClick);

  document.getElementById('auth-tab-signin')?.addEventListener('click', () => switchAuthTab('signin'));
  document.getElementById('auth-tab-signup')?.addEventListener('click', () => switchAuthTab('signup'));
  document.getElementById('btn-toggle-pw')?.addEventListener('click', togglePasswordVisibility);
  document.getElementById('auth-form')?.addEventListener('submit', handleAuthSubmit);
  document.getElementById('auth-verify-form')?.addEventListener('submit', handleVerifySubmit);
  document.getElementById('btn-verify-back')?.addEventListener('click', () => {
    pendingClerkVerify = null;
    hideVerifyStep();
  });
  document.getElementById('btn-forgot-password')?.addEventListener('click', handleForgotPassword);
  document.getElementById('auth-reset-form')?.addEventListener('submit', handlePasswordResetSubmit);
  document.getElementById('btn-resend-reset')?.addEventListener('click', handleResendResetCode);
  document.getElementById('btn-reset-back')?.addEventListener('click', () => {
    pendingPasswordReset = null;
    hideVerifyStep();
  });
  document.getElementById('auth-phone-form')?.addEventListener('submit', handlePhoneFixSubmit);
  document.getElementById('btn-verify-clerk-ui')?.addEventListener('click', openClerkFallbackUI);
  document.getElementById('btn-resend-verify')?.addEventListener('click', handleResendVerifyCode);

  document.getElementById('btn-role-switch-logout')?.addEventListener('click', async () => {
    const targetRole = pendingSwitchRole || (currentUser?.role === 'tenant' ? 'landlord' : 'tenant');
    pendingSwitchRole = null;
    closeModal('modal-role-notice');
    await handleLogout();
    openAuthModalForRole(targetRole);
  });
  document.getElementById('btn-confirm-proceed')?.addEventListener('click', () => {
    const fn = confirmCallback;
    confirmCallback = null;
    closeModal('modal-confirm');
    if (typeof fn === 'function') fn();
  });

  document.getElementById('visit-request-form')?.addEventListener('submit', handleSubmitVisitRequest);
  document.getElementById('flag-listing-form')?.addEventListener('submit', handleSubmitFlag);
  document.getElementById('flag-tenant-form')?.addEventListener('submit', handleSubmitTenantFlag);
  document.getElementById('lp-photo-file')?.addEventListener('change', handlePhotoFileChange);
  document.getElementById('list-property-form')?.addEventListener('submit', handlePublishProperty);
  document.getElementById('lp-pincode')?.addEventListener('input', (e) => {
    e.target.value = e.target.value.replace(/\D/g, '').slice(0, 6);
  });

  document.getElementById('btn-landlord-new-listing')?.addEventListener('click', () => switchLandlordSubtab('list'));
  document.getElementById('btn-add-another')?.addEventListener('click', () => switchLandlordSubtab('list'));
  document.querySelectorAll('[data-subtab]').forEach((btn) => {
    btn.addEventListener('click', () => switchLandlordSubtab(btn.dataset.subtab));
  });
  document.getElementById('inbox-status-filters')?.addEventListener('click', (e) => {
    const pill = e.target.closest('[data-status]');
    if (!pill) return;
    activeInboxFilter = pill.dataset.status;
    document.querySelectorAll('#inbox-status-filters .filter-pill').forEach((el) => {
      el.classList.toggle('is-active', el === pill);
    });
    renderLandlordInbox();
  });
  document.getElementById('landlord-inbox-list')?.addEventListener('click', (e) => {
    const flagTenantBtn = e.target.closest('[data-flag-tenant]');
    if (flagTenantBtn) {
      openFlagTenantModal(
        flagTenantBtn.dataset.flagTenant,
        flagTenantBtn.dataset.flagTenantName,
        flagTenantBtn.dataset.flagTenantEmail
      );
      return;
    }
    const btn = e.target.closest('[data-req-action]');
    if (btn) updateRequestStatus(btn.dataset.reqId, btn.dataset.reqAction);
  });
  document.getElementById('landlord-listings-grid')?.addEventListener('change', (e) => {
    const checkbox = e.target.closest('[data-occupied-checkbox]');
    if (!checkbox) return;
    handleToggleOccupiedCheckbox(checkbox.dataset.occupiedCheckbox, checkbox.checked, checkbox);
  });
  document.getElementById('landlord-listings-grid')?.addEventListener('click', (e) => {
    const delBtn = e.target.closest('[data-delete-prop]');
    if (delBtn) deleteListing(delBtn.dataset.deleteProp);
  });

  document.querySelectorAll('[data-footer-pincode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (currentUser?.role === 'landlord') {
        pendingSwitchRole = 'tenant';
        openRoleNotice('Log out of Owner mode to browse Tenant listings.');
        return;
      }
      document.getElementById('search-area').value = '';
      document.getElementById('search-pincode').value = btn.dataset.footerPincode;
      switchMode('tenant');
      triggerListingsSearch();
    });
  });
  document.getElementById('footer-tenant-btn')?.addEventListener('click', () => switchMode('tenant'));
  document.getElementById('footer-landlord-btn')?.addEventListener('click', () => switchMode('landlord'));
  document.getElementById('footer-privacy-btn')?.addEventListener('click', () => openModal('modal-privacy'));
  document.getElementById('footer-terms-btn')?.addEventListener('click', () => openModal('modal-terms'));
  document.getElementById('footer-reset-demo-btn')?.addEventListener('click', clearLocalBrowserData);

  document.querySelectorAll('[data-close-modal]').forEach((btn) => {
    btn.addEventListener('click', () => closeModal(btn.dataset.closeModal));
  });
  document.querySelectorAll('.modal-backdrop').forEach((backdrop) => {
    backdrop.addEventListener('click', (e) => {
      if (e.target === backdrop) closeModal(backdrop.id);
    });
  });
  document.getElementById('drawer-requests')?.addEventListener('click', (e) => {
    if (e.target.id === 'drawer-requests') closeDrawerRequests();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('.modal-backdrop:not(.hidden)').forEach((el) => closeModal(el.id));
    if (!document.getElementById('drawer-requests')?.classList.contains('hidden')) closeDrawerRequests();
  });
}

window.addEventListener('DOMContentLoaded', async () => {
  bindEvents();
  updateBackendStatusBanner();
  renderCategoryChips();
  document.getElementById('btn-forgot-password')?.classList.toggle('hidden', !isClerkConfigured);
  await hydrateFromSupabase();
  renderAuthNav();
  if (profileNeedsPhone) showPhoneStep(lastProfileSyncError);

  // Restore Owner dashboard on refresh if signed in as an owner
  if (currentUser?.role === 'landlord') {
    switchMode('landlord');
  } else {
    renderListings();
    updateBadges();
  }
});
