const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const path = require('path');
const axios = require('axios');
const multer = require('multer');
const upload = multer({ dest: 'uploads/' });
const fs = require('fs');
const cron = require('node-cron');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const { AsyncLocalStorage } = require('async_hooks');
require('dotenv').config();

const app = express();
// Railway (like most PaaS providers) terminates HTTPS at its proxy layer and
// forwards plain HTTP internally to this app — without this, req.protocol
// always reports "http" even when the actual visitor connected over https,
// which broke the Graph OAuth redirect_uri matching (Microsoft requires an
// exact match, and "http://..." != "https://..." as far as it's concerned).
app.set('trust proxy', true);
const port = process.env.PORT || 3000;

// Shared mailbox
const SHARED_MAILBOX = 'support@e-techsystemsja.com';

// ============================================================
// SELF-REFRESHING MICROSOFT GRAPH TOKEN (for the shared mailbox)
// ============================================================
// Graph access tokens cannot be made to never expire — that's a Microsoft
// platform limit, not a config option. What CAN last effectively forever is
// the refresh_token issued alongside it (as long as it's used at least once
// every ~90 days), which this exchanges for a fresh access_token
// automatically whenever the stored one is close to expiring. This replaces
// the old approach of manually pasting a new MS_GRAPH_TOKEN into Railway
// roughly every hour.
const MS_CLIENT_ID_SERVER = 'e87a6592-aaa5-4a13-9c85-8dbc8e9cd7b2';
const MS_TENANT_ID_SERVER = '799ae988-9d3d-40d3-bf5c-93197f5d8d44';
const GRAPH_SCOPES = 'https://graph.microsoft.com/Mail.Send https://graph.microsoft.com/Mail.ReadWrite offline_access';

async function getStoredGraphAuth() {
  if (!dbConnected) return null;
  try {
    const result = await pool.query('SELECT access_token, refresh_token, expires_at FROM graph_auth WHERE id = 1');
    return result.rows[0] || null;
  } catch (err) { return null; }
}

async function saveGraphAuth(accessToken, refreshToken, expiresInSeconds) {
  const expiresAt = new Date(Date.now() + expiresInSeconds * 1000);
  await pool.query(
    `INSERT INTO graph_auth (id, access_token, refresh_token, expires_at, updated_at)
     VALUES (1, $1, $2, $3, CURRENT_TIMESTAMP)
     ON CONFLICT (id) DO UPDATE SET access_token = $1, refresh_token = $2, expires_at = $3, updated_at = CURRENT_TIMESTAMP`,
    [accessToken, refreshToken, expiresAt]
  );
}

async function refreshGraphToken(refreshToken) {
  const response = await axios.post(
    `https://login.microsoftonline.com/${MS_TENANT_ID_SERVER}/oauth2/v2.0/token`,
    new URLSearchParams({
      client_id: MS_CLIENT_ID_SERVER,
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      scope: GRAPH_SCOPES
    }),
    { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
  );
  const { access_token, refresh_token, expires_in } = response.data;
  // Microsoft may or may not rotate the refresh_token on each use — if it
  // doesn't send a new one, keep using the current one.
  await saveGraphAuth(access_token, refresh_token || refreshToken, expires_in);
  return access_token;
}

// The one function everything else should call — always returns a valid,
// current token (refreshing automatically if needed), or null if the shared
// mailbox has never been connected at all.
async function getValidGraphToken() {
  const stored = await getStoredGraphAuth();
  if (!stored || !stored.access_token) {
    return process.env.MS_GRAPH_TOKEN || null; // fallback for a not-yet-migrated deployment
  }
  const refreshBufferMs = 5 * 60 * 1000; // refresh 5 minutes before actual expiry
  const isExpiringSoon = new Date(stored.expires_at).getTime() - refreshBufferMs < Date.now();
  if (isExpiringSoon && stored.refresh_token) {
    try {
      return await refreshGraphToken(stored.refresh_token);
    } catch (err) {
      console.error('❌ Failed to auto-refresh Graph token:', err.response?.data?.error_description || err.message);
      return stored.access_token; // fall back to what we have rather than fail outright
    }
  }
  return stored.access_token;
}


// Technician email mapping
const TECH_EMAILS = {
  'Shanice': 'shanice@e-techsystemsja.com',
  'Roger': 'roger@e-techsystemsja.com',
  'Joshua': 'joshua@e-techsystemsja.com',
  'Rochelle': 'rochelle@e-techsystemsja.com',
  'Akeem': 'akeem@e-techsystemsja.com',
  'Marvin': 'marvin@e-techsystemsja.com',
  'Shavene': 'shavene@e-techsystemsja.com',
  'Venessa': 'venessa@e-techsystemsja.com'
};

// Admin email for reports
const ADMIN_EMAIL = 'support@e-techsystemsja.com';

// ============================================================
// REQUIRED ENVIRONMENT VARIABLES
// ============================================================
// These must be set in Railway (or your .env locally). The app refuses to
// start without them rather than silently falling back to insecure defaults.
const REQUIRED_ENV_VARS = [
  'DATABASE_URL',
  'JWT_SECRET',
  'ADMIN_USERNAME', 'ADMIN_PASSWORD',
  'TECH_USERNAME', 'TECH_PASSWORD',
];
const missingEnvVars = REQUIRED_ENV_VARS.filter(name => !process.env[name]);
if (missingEnvVars.length > 0) {
  console.error('❌ Missing required environment variables: ' + missingEnvVars.join(', '));
  console.error('   Set these in Railway → Variables (or a local .env file) before starting the server.');
  console.error('   See .env.example for the full list.');
  process.exit(1);
}

// ============================================================
// DATABASE CONNECTION
// ============================================================

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  connectionTimeoutMillis: 10000,
});

// The database can drop an idle pooled connection (restart, failover, an
// admin terminating sessions). pg reports that as an error event on the
// pool; with no listener Node treats it as unhandled and the whole server
// exits. Log it instead: the pool discards that client and opens a fresh
// connection on the next query.
pool.on('error', (err) => {
  console.error('⚠️ Idle DB connection lost:', err.message);
});

let dbConnected = false;

pool.connect((err, client, release) => {
  if (err) {
    console.error('❌ DB Error:', err.message);
  } else {
    console.log('✅ DB Connected');
    dbConnected = true;
    release();
    // Schema change for client full logos (also in migrations/004). Safe to
    // re-run; a failure is logged and the server keeps running.
    pool.query('ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_full_url TEXT')
      .then(() => console.log('✅ clients.logo_full_url column ready'))
      .catch(e => console.error('❌ Could not add clients.logo_full_url:', e.message));
    // Set by client edits (PUT /api/clients/:name); also in migrations/012.
    pool.query('ALTER TABLE clients ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP')
      .then(() => console.log('✅ clients.updated_at column ready'))
      .catch(e => console.error('❌ Could not add clients.updated_at:', e.message));
    // Keep a client's logo colours on dark themes (also in migrations/011).
    // false (the default) = shown white on dark, as before.
    pool.query('ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_keep_colours BOOLEAN DEFAULT false')
      .then(() => console.log('✅ clients.logo_keep_colours column ready'))
      // INT-7: dark versions, display per theme and the sync stamp (also in
      // migrations/025), after logo_keep_colours, which the one-time move reads.
      .then(() => runSchema(CLIENT_LOGO_SCHEMA))
      .then(() => console.log('✅ Client logo display columns ready'))
      // Once per client: its logos go to its linked EEST client (INT-7).
      .then(() => pool.query("UPDATE clients SET logos_sent_eest = true WHERE eest_client_id IS NOT NULL AND NOT logos_sent_eest RETURNING id"))
      .then(r => r.rows.forEach(c => queueEest('client-logos', c.id)))
      // INT-17: once, the repo's logo files are saved as their clients' logos, and every linked
      // client's logos go to Operations Center again.
      .then(() => moveRepoLogosToDb())
      .catch(e => console.error('❌ Could not add clients.logo_keep_colours:', e.message));
    // First-login walkthrough (also in migrations/005). NULL = not done yet.
    pool.query('ALTER TABLE users ADD COLUMN IF NOT EXISTS onboarded_at TIMESTAMP')
      .then(() => console.log('✅ users.onboarded_at column ready'))
      .catch(e => console.error('❌ Could not add users.onboarded_at:', e.message));
    // Staff walkthroughs (also in migrations/013).
    pool.query(STAFF_ONBOARDING_SCHEMA)
      .then(() => console.log('✅ staff_onboarding table ready'))
      .catch(e => console.error('❌ Could not create staff_onboarding:', e.message));
    // Separate controller, reader and lock warranties on doors (also in migrations/008).
    runSchema(DOOR_WARRANTY_SCHEMA)
      .then(() => console.log('✅ Door part warranty columns ready'))
      .catch(e => console.error('❌ Could not add door part warranty columns:', e.message));
    // Next Service Due on the physical asset tables (also in migrations/009).
    runSchema(SERVICE_DUE_SCHEMA)
      .then(() => console.log('✅ Next service due columns ready'))
      .catch(e => console.error('❌ Could not add next service due columns:', e.message));
    // INT-21: once, existing site names start with a capital letter.
    capitaliseZoneNamesOnce()
      .catch(e => console.error('❌ Could not capitalise site names (runs again at the next start):', e.message));
    // FEAT-020: what each client user hid from Needs your attention (also in migrations/031).
    runSchema(DISMISS_SCHEMA)
      .then(() => console.log('✅ Hidden attention items ready'))
      .catch(e => console.error('❌ Could not set up hidden attention items:', e.message));
    // FEAT-014: the client admin's Activity page (also in migrations/030).
    runSchema(ACTIVITY_SCHEMA)
      .then(() => classifyOldActivity())
      .then(() => console.log('✅ Activity log columns ready'))
      .catch(e => console.error('❌ Could not set up the activity log columns:', e.message));
    // FEAT-013: two-factor sign-in for client accounts (also in migrations/029).
    runSchema(TWO_FACTOR_SCHEMA)
      .then(() => console.log('✅ Two-factor sign-in columns ready'))
      .catch(e => console.error('❌ Could not set up two-factor sign-in:', e.message));
    // Camera login, admin only (also in migrations/010). Then, once ever,
    // logins written in camera comments are moved into the new fields.
    runSchema(CAMERA_LOGIN_SCHEMA)
      .then(() => { console.log('✅ Camera login columns ready'); return moveCameraLoginsFromComments(); })
      .catch(e => console.error('❌ Could not set up camera login columns:', e.message));
    // EEST client and zone links, and the EEST outbox (also in migrations/014).
    runSchema(EEST_LINK_SCHEMA)
      .then(() => { console.log('✅ EEST link columns ready'); return runSchema(EEST_DEVICE_SCHEMA); })
      // Commissioned devices from EEST (also in migrations/015).
      .then(() => { console.log('✅ EEST device columns ready'); return runSchema(CLIENT_SLA_SCHEMA); })
      // Maintenance SLA from EEST (also in migrations/016).
      .then(() => { console.log('✅ Client SLA columns ready'); return Promise.all([queueServiceDueIfNeeded(), queueRenewalsIfNeeded()]); })
      .then(() => runEestOutbox())
      .catch(e => console.error('❌ Could not set up the EEST link:', e.message));
    // FEAT-012: software has a site, like every other asset (also in migrations/028).
    runSchema(['ALTER TABLE software ADD COLUMN IF NOT EXISTS zone TEXT'])
      .then(() => console.log('✅ Software site column ready'))
      .catch(e => console.error('❌ Could not add the software site column:', e.message));
    // R1: the Other equipment asset tab (also in migrations/024).
    runSchema(OTHER_EQUIPMENT_SCHEMA)
      .then(() => console.log('✅ Other equipment table ready'))
      .catch(e => console.error('❌ Could not create the other equipment table:', e.message));
    // Service request chat (also in migrations/017).
    runSchema(SR_MESSAGE_SCHEMA)
      .then(() => console.log('✅ SR message tables ready'))
      .catch(e => console.error('❌ Could not create SR message tables:', e.message));
    // The client's answers to "Needs your attention" (also in migrations/018).
    runSchema(CLIENT_ATTENTION_SCHEMA)
      .then(() => console.log('✅ Client attention table ready'))
      .catch(e => console.error('❌ Could not create the client attention table:', e.message));
    // Demo service requests and the client's demo switch (also in migrations/019).
    runSchema(DEMO_SCHEMA)
      .then(() => console.log('✅ Demo data columns ready'))
      .catch(e => console.error('❌ Could not add the demo data columns:', e.message));
    // Door parts from EEST and the controller's MAC on doors (also in migrations/020).
    runSchema(EEST_DOOR_PARTS_SCHEMA)
      .then(() => console.log('✅ EEST door parts ready'))
      .catch(e => console.error('❌ Could not set up EEST door parts:', e.message));
    // Stored monthly reports (also in migrations/006). Once ready, sends a
    // missed monthly report and retries failed deliveries.
    // Password reset links (also in migrations/007).
    runSchema(PASSWORD_RESET_SCHEMA)
      .then(() => console.log('✅ Password reset tables ready'))
      .catch(e => console.error('❌ Could not create password reset tables:', e.message));
    ensureReportTables()
      .then(() => { console.log('✅ Report tables ready'); return runSchema(EXPIRY_ALERT_SCHEMA); })
      .then(() => { console.log('✅ Expiry alert tables ready'); return runReportMaintenance(); })
      .catch(e => console.error('❌ Could not create report or expiry alert tables:', e.message));
  }
});

// ============================================================
// MIDDLEWARE
// ============================================================

app.use(cors());
// FEAT-014: the request behind each activity entry (device and masked IP).
app.use((req, res, next) => activityContext.run({ req }, next));
app.use(express.json({ limit: '50mb' }));
// EEST's key-checked aliases of existing routes (see EEST LINK below).
app.use(eestPassthrough);
// The app folder is served as static files, so server-only files are
// refused first (404), matched on the decoded, normalised path, any case.
const SERVER_ONLY_PATHS = /^\/(?:server\.js|package\.json|package-lock\.json|(?:migrations|node_modules|uploads|\.github)(?:\/|$))|\.(?:md|sql)$/i;
app.use((req, res, next) => {
  let p;
  try { p = decodeURIComponent(req.path); } catch (e) { return res.status(404).send('Not found'); }
  p = path.posix.normalize('/' + p.replace(/\\/g, '/'));
  if (SERVER_ONLY_PATHS.test(p)) return res.status(404).send('Not found');
  next();
});
// Self-hosted third-party files (icons, DOMPurify), so a blocked CDN can't break
// the app. Each lives under a versioned folder, so they can be cached for a year:
// an upgrade gets a new path.
app.use('/vendor', express.static(path.join(__dirname, 'vendor'), { maxAge: '365d', immutable: true, fallthrough: false }));
// The mobile app's own address (mobile.e-techsystemsja.com): any host that
// starts with "mobile." serves field-app.html for every page, never the
// dashboard, with the manifest starting at "/". /api and files work as usual.
const isMobileHost = req => String(req.hostname || '').toLowerCase().startsWith('mobile.');
app.use((req, res, next) => {
  if ((req.method !== 'GET' && req.method !== 'HEAD') || req.path.startsWith('/api/') || !isMobileHost(req)) return next();
  if (req.path === '/field-manifest.json' || req.path === '/manifest.json') {
    const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, 'field-manifest.json'), 'utf8'));
    return res.type('application/manifest+json').send({ ...manifest, id: '/', start_url: '/' });
  }
  if (path.extname(req.path) && !req.path.endsWith('.html')) return next();
  res.sendFile(path.join(__dirname, 'field-app.html'));
});
app.use(express.static(__dirname));

// ============================================================
// LOGGING HELPER
// ============================================================

// Resolves a client_id to its real name from the clients table, instead of the
// old hardcoded id===1?'KFTL':id===2?'KWL':'Unknown' check that every edit-route
// activity log used — which meant any client besides KFTL/KWL always logged as
// "Unknown" in the activity feed.
async function getClientNameById(clientId) {
  if (clientId == null) return 'Unknown';
  try {
    const result = await pool.query('SELECT name FROM clients WHERE id=$1', [clientId]);
    return result.rows[0]?.name || 'Unknown';
  } catch (err) {
    return 'Unknown';
  }
}

// FEAT-014: each entry also records who acted (a client account, E-Tech or CAMS itself), a type
// for the client admin's Activity page, whether that page shows it, and where it came from: the
// browser and device, and the IP with its last two parts hidden (the full IP is never stored).
// The request comes from activityContext, so every existing logActivity call gets these too.
const ACTIVITY_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS activity_log (
    id SERIAL PRIMARY KEY,
    client_id INTEGER REFERENCES clients(id) ON DELETE CASCADE,
    username VARCHAR(100),
    action VARCHAR(50),
    detail TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS user_id INTEGER`,
  `ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS actor_kind TEXT`,
  `ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS category TEXT`,
  `ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS client_visible BOOLEAN`,
  `ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS ip_masked TEXT`,
  `ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS device TEXT`,
  `CREATE INDEX IF NOT EXISTS activity_log_client_created_idx ON activity_log (client_id, created_at DESC)`,
];
// FEAT-020: an item a client user hid with × on Needs your attention / Needs from you, and its
// version when they did (the item's dates, its latest message): anything new changes the
// version and the item shows again. Hiding answers nothing; E-Tech still sees it as waiting.
const DISMISS_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS portal_dismissals (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_key TEXT NOT NULL,
    version TEXT NOT NULL DEFAULT '',
    dismissed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, item_key)
  )`,
];
const activityContext = new AsyncLocalStorage();

// 190.80.12.34 → 190.80.x.x; IPv6 keeps its first two groups.
function maskIp(ip) {
  let s = String(ip || '').trim();
  if (!s) return null;
  if (s.startsWith('::ffff:')) s = s.slice(7);
  const v4 = s.match(/^(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}$/);
  if (v4) return `${v4[1]}.${v4[2]}.x.x`;
  if (s.includes(':')) { const g = s.split(':').filter(Boolean); return g.length >= 2 ? `${g[0]}:${g[1]}:x:x` : null; }
  return null;
}
// "Chrome on Windows", "Safari on iPhone"… from the browser's user agent. Only this summary is kept.
function deviceOf(ua) {
  ua = String(ua || '');
  if (!ua) return null;
  const browser = /Edg\//.test(ua) ? 'Edge' : /OPR\/|Opera/.test(ua) ? 'Opera' : /Firefox\//.test(ua) ? 'Firefox'
    : /Chrome\/|CriOS\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : /node|undici|curl|axios|python/i.test(ua) ? 'App' : 'Browser';
  const os = /iPhone/.test(ua) ? 'iPhone' : /iPad/.test(ua) ? 'iPad' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows'
    : /Mac OS X|Macintosh/.test(ua) ? 'Mac' : /CrOS/.test(ua) ? 'Chromebook' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${browser} on ${os}` : browser;
}

// The Activity page's types: signin, team, requests, projects, downloads (else other).
function activityCategory(action, detail) {
  const d = String(detail || '');
  if (/^(Sent a password reset link to|Two-factor sign-in reset for|Walkthrough reset for)/.test(d)) return 'team';
  if (['Login', 'Login failed', 'Locked out', '2FA', 'Password reset', 'Account activated'].includes(action)) return 'signin';
  if (action === 'Invited') return 'team';
  if (/^(Removed |Revoked invite for |Site access updated for |Name for )/.test(d) || (action === 'Updated' && /^\S+@\S+ (disabled|re-enabled)$/.test(d))) return 'team';
  if (action === 'Download') return 'downloads';
  if (action === 'Message' || /^SR /.test(d) || /^(Maintenance visit at |Renewal quote requested)/.test(d)) return 'requests';
  if (/^(Change order |Marked arranged: |Asked E-Tech about: |Site access for the installation )/.test(d)) return 'projects';
  return 'other';
}

// Client accounts by email or name (some entries are logged by name), cached for a minute.
let clientPeopleCache = { at: 0, byKey: new Map() };
async function clientPeople() {
  if (Date.now() - clientPeopleCache.at < 60000) return clientPeopleCache.byKey;
  const rows = (await pool.query("SELECT id, email, first_name, last_name, client_id FROM users WHERE role IN ('client_admin','client_user')")).rows;
  const byKey = new Map();
  for (const u of rows) {
    byKey.set(String(u.email).toLowerCase(), u);
    const name = `${u.first_name || ''} ${u.last_name || ''}`.trim().toLowerCase();
    if (name && !byKey.has(name)) byKey.set(name, u);
  }
  clientPeopleCache = { at: Date.now(), byKey };
  return byKey;
}
async function clientPersonFor(clientId, username) {
  const u = (await clientPeople()).get(String(username || '').trim().toLowerCase());
  return u && Number(u.client_id) === Number(clientId) ? u : null;
}

// opts: { category, visible, actor: 'client' | 'etech' | 'system' } override what's worked out.
async function logActivity(clientId, username, action, detail, opts = {}) {
  if (!dbConnected) return;
  try {
    const ctx = activityContext.getStore();
    const req = ctx && ctx.req;
    const user = req && req.user;
    clientId = clientId || 1;
    let actor = opts.actor || null, userId = null;
    if (user && (user.role === 'client_admin' || user.role === 'client_user')) { actor = actor || 'client'; userId = user.id; }
    else if (user) actor = actor || 'etech';
    if (!actor || (actor === 'client' && !userId)) {
      const p = await clientPersonFor(clientId, username);
      if (p) { actor = 'client'; userId = p.id; }
      else actor = actor || (['CAMS', 'Operations Center', 'system'].includes(username) ? 'system' : 'etech');
    }
    const category = opts.category || activityCategory(action, detail);
    const visible = opts.visible != null ? !!opts.visible : actor === 'client' || (actor === 'etech' && category === 'team');
    const viaOps = !!(req && req.eestIntegration);
    await pool.query(
      'INSERT INTO activity_log (client_id, username, action, detail, user_id, actor_kind, category, client_visible, ip_masked, device) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)',
      [clientId, username || 'system', action, detail, userId, actor, category, visible,
       req && !viaOps ? maskIp(req.ip) : null, req ? (viaOps ? 'Operations Center' : deviceOf(req.get('user-agent'))) : null]
    );
  } catch (err) {
    console.error('Failed to log activity:', err.message);
  }
}

// Entries from before FEAT-014: worked out once from who logged them (no device or IP).
async function classifyOldActivity() {
  for (let round = 0; round < 500; round++) {
    const rows = (await pool.query('SELECT id, client_id, username, action, detail FROM activity_log WHERE category IS NULL ORDER BY id LIMIT 1000')).rows;
    if (!rows.length) return;
    for (const r of rows) {
      const p = await clientPersonFor(r.client_id, r.username);
      const actor = p ? 'client' : ['CAMS', 'Operations Center', 'system'].includes(r.username) ? 'system' : 'etech';
      const category = activityCategory(r.action, r.detail);
      await pool.query('UPDATE activity_log SET category=$2, actor_kind=$3, user_id=$4, client_visible=$5 WHERE id=$1',
        [r.id, category, actor, p ? p.id : null, actor === 'client' || (actor === 'etech' && category === 'team')]);
    }
  }
}

// Validates the client of every import row before anything is inserted. Returns the
// parsed client_id for each row, or null after sending a 400 if any row is unusable.
async function validateImportClients(rows, res) {
  if (!Array.isArray(rows) || rows.length === 0) {
    res.status(400).json({ error: 'Import body must be a non-empty array of rows.' });
    return null;
  }
  const clientIds = rows.map(r => {
    const raw = r && r.client_id != null ? String(r.client_id).trim() : '';
    return /^\d+$/.test(raw) && Number(raw) > 0 ? Number(raw) : null;
  });
  if (clientIds.some(id => id === null)) {
    res.status(400).json({ error: 'Every row needs a client. Select a client before importing.' });
    return null;
  }
  const distinct = [...new Set(clientIds)];
  // ids beyond the int4 range cannot exist and would make the lookup itself throw
  const lookup = distinct.filter(id => id <= 2147483647);
  const result = lookup.length ? await pool.query('SELECT id FROM clients WHERE id = ANY($1)', [lookup]) : { rows: [] };
  const known = new Set(result.rows.map(c => Number(c.id)));
  const unknown = distinct.filter(id => !known.has(id));
  if (unknown.length) {
    res.status(400).json({ error: 'Unknown client id(s): ' + unknown.join(', ') });
    return null;
  }
  return clientIds;
}

// Builds a client-aware activity log entry for an asset import/add. Import
// routes used to always log client_id=1 (KFTL) regardless of which client the
// assets actually belonged to, and never named the client in the log text at
// all — this fixes both.
async function describeClientsForLog(rows) {
  const ids = [...new Set(rows.map(r => r.client_id).filter(id => id != null))];
  if (ids.length === 0) return { clientIdForLog: 1, clientLabel: '' };
  try {
    const result = await pool.query('SELECT id, name FROM clients WHERE id = ANY($1)', [ids]);
    const nameById = {};
    result.rows.forEach(c => { nameById[c.id] = c.name; });
    const names = ids.map(id => nameById[id] || `client #${id}`);
    const label = names.length === 1 ? ` for ${names[0]}` : ` across ${names.length} clients (${names.join(', ')})`;
    return { clientIdForLog: ids[0], clientLabel: label };
  } catch (err) {
    return { clientIdForLog: ids[0], clientLabel: '' };
  }
}

// ============================================================
// EMAIL NOTIFICATION HELPER
// ============================================================

// Sends through the shared mailbox; throws on failure.
async function postGraphMail(to, subject, body, authHeader) {
  const emailData = {
    message: {
      subject: subject,
      body: { contentType: 'HTML', content: body },
      toRecipients: to.split(',').map(email => ({ emailAddress: { address: email.trim() } }))
    }
  };
  await axios.post(`https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/sendMail`, emailData, {
    headers: { Authorization: authHeader, 'Content-Type': 'application/json' }
  });
}

async function sendEmailNotification(to, subject, body, authHeader) {
  try {
    await postGraphMail(to, subject, body, authHeader);
    return true;
  } catch (err) {
    console.error('Email notification failed:', err.message);
    return false;
  }
}

// ---- Email preferences for client users (FEAT-010) ----
// Each non-essential email to a client user checks their choice first.
// Invites, password resets and security messages are always sent. Defaults:
// everything for client admins; for client users, replies on their own
// requests and visits / site access. users.email_prefs NULL = the defaults.
const EMAIL_PREFS = [
  { key: 'sr_own', label: 'Replies on my service requests' },
  { key: 'sr_all', label: "Updates on all my organisation's service requests" },
  { key: 'visits', label: 'Maintenance visits and site access requests' },
  { key: 'renewals', label: 'Renewals and expiring warranties/MSAs' },
  { key: 'monthly_report', label: 'Monthly report' },
  // FEAT-011: "Time to schedule your next service", for clients without an active SLA.
  { key: 'service_reminders', label: 'Service reminders' },
  // INT-13: "Manlift required at Main Warehouse by Jan 12", when raised and 3 days before.
  { key: 'project_requests', label: 'Things E-Tech needs from you on projects' },
  // INT-14: "Your handover pack for <project> is ready", once per finished project.
  { key: 'handover_packs', label: 'Handover packs for finished projects' },
];
const EMAIL_PREF_KEYS = EMAIL_PREFS.map(p => p.key);
function emailPrefsOf(u) {
  const admin = u && u.role === 'client_admin';
  const defaults = { sr_own: true, sr_all: admin, visits: true, renewals: admin, monthly_report: admin, service_reminders: true, project_requests: true, handover_packs: true };
  const saved = (u && u.email_prefs && typeof u.email_prefs === 'object') ? u.email_prefs : {};
  const out = {};
  for (const k of EMAIL_PREF_KEYS) out[k] = typeof saved[k] === 'boolean' ? saved[k] : defaults[k];
  return out;
}
// Active users of a client with their choices.
async function clientUsersWithPrefs(clientId) {
  return (await pool.query("SELECT id, LOWER(email) AS email, role, email_prefs FROM users WHERE client_id=$1 AND status='active'", [clientId])).rows
    .map(u => ({ ...u, prefs: emailPrefsOf(u) }));
}
// Drops client users who switched this kind of email off. Addresses that
// aren't CAMS users (a client's contact email, extra report recipients) stay.
async function filterByEmailPref(emails, key) {
  const list = normaliseEmails(emails);
  if (!list.length) return list;
  const users = (await pool.query("SELECT LOWER(email) AS email, role, email_prefs FROM users WHERE LOWER(email) = ANY($1::text[])", [list])).rows;
  const off = new Set(users.filter(u => !emailPrefsOf(u)[key]).map(u => u.email));
  return list.filter(e => !off.has(e));
}
// One-click link that turns off just this kind of email for this user.
const emailPrefSig = (userId, key) => crypto.createHmac('sha256', process.env.JWT_SECRET).update(`email-pref:${userId}:${key}`).digest('base64url');
async function emailPrefsFooter(email, key) {
  try {
    const u = (await pool.query("SELECT id FROM users WHERE LOWER(email)=LOWER($1)", [email])).rows[0];
    if (!u || !EMAIL_PREF_KEYS.includes(key)) return '';
    const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
    const link = `${appUrl}/api/email-prefs/one-click?t=${u.id}.${key}.${emailPrefSig(u.id, key)}`;
    return `<hr><p style="color:#888;font-size:12px;"><a href="${link}" style="color:#888;">Change which emails you get</a> · You can also change them in CAMS under My email settings.</p>`;
  } catch (err) { return ''; }
}

// ---- SR emails that can be replied to (FEAT-009) ----
// Every SR email carries [SR-1234] in its subject and is sent as a draft
// then sent, so its conversationId and internetMessageId can be saved against
// the SR (sr_email_threads); replies are matched to the SR by those. If the
// draft can't be made, it's sent the plain way (the subject tag still matches).
const GRAPH_MAILBOX = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}`;
function srSubject(subject, sr) {
  const tag = `[${sr.sr_id}]`;
  return subject.includes(tag) ? subject : `${subject} ${tag}`;
}
async function sendSrEmail(to, subject, html, sr, authHeader) {
  if (!sr || !sr.id || !sr.sr_id) return sendEmailNotification(to, subject, html, authHeader);
  const tagged = srSubject(subject, sr);
  let draft;
  try {
    draft = (await axios.post(`${GRAPH_MAILBOX}/messages`, {
      subject: tagged, body: { contentType: 'HTML', content: html },
      toRecipients: String(to).split(',').map(e => ({ emailAddress: { address: e.trim() } })),
    }, { headers: { Authorization: authHeader, 'Content-Type': 'application/json' }, timeout: 15000 })).data;
  } catch (err) {
    console.error('SR email draft failed, sending the plain way:', err.response?.data?.error?.message || err.message);
    return sendEmailNotification(to, tagged, html, authHeader);
  }
  try {
    await axios.post(`${GRAPH_MAILBOX}/messages/${encodeURIComponent(draft.id)}/send`, null, { headers: { Authorization: authHeader }, timeout: 15000 });
  } catch (err) {
    console.error('SR email send failed:', err.response?.data?.error?.message || err.message);
    axios.delete(`${GRAPH_MAILBOX}/messages/${encodeURIComponent(draft.id)}`, { headers: { Authorization: authHeader }, timeout: 8000 }).catch(() => {});
    return false;
  }
  try {
    await pool.query('INSERT INTO sr_email_threads (sr_id, conversation_id, internet_message_id) VALUES ($1,$2,$3)', [sr.id, draft.conversationId || null, draft.internetMessageId || null]);
  } catch (err) { console.error('Could not record the SR email thread:', err.message); }
  return true;
}

// Every active user of a client, lowercased and de-duplicated.
async function getClientUserEmails(clientId) {
  const result = await pool.query("SELECT DISTINCT LOWER(email) AS email FROM users WHERE client_id=$1 AND status='active'", [clientId]);
  return result.rows.map(r => r.email);
}

// One email per client user (never a shared To/CC). Returns how many were
// sent; skips without a client or token, and never throws. With an SR, each
// user's choice decides (FEAT-010): the person who raised it gets it with
// "Replies on my service requests", everyone else with "Updates on all my
// organisation's service requests".
async function notifyClientUsers(clientId, subject, html, token, sr) {
  if (!clientId || !token) return 0;
  let sent = 0;
  try {
    const creator = String((sr && sr.created_by) || '').toLowerCase();
    for (const u of await clientUsersWithPrefs(clientId)) {
      const key = sr && u.email === creator ? 'sr_own' : 'sr_all';
      if (!u.prefs[key]) continue;
      const body = html + await emailPrefsFooter(u.email, key);
      if (await (sr ? sendSrEmail(u.email, subject, body, sr, `Bearer ${token}`) : sendEmailNotification(u.email, subject, body, `Bearer ${token}`))) sent++;
    }
  } catch (err) {
    console.error('Could not notify client users:', err.message);
  }
  return sent;
}

// ---- Multiple technicians per SR ----
// service_requests.assigned_to holds a comma-separated list ("Roger, Akeem");
// empty or "Unassigned" means nobody. Tech names never contain commas.
function parseAssignees(v) {
  const list = Array.isArray(v) ? v : String(v == null ? '' : v).split(',');
  return [...new Set(list.map(s => String(s == null ? '' : s).trim()).filter(s => s && s !== 'Unassigned'))];
}
function formatAssignees(arr) { return arr.length ? arr.join(', ') : 'Unassigned'; }
// Request body assigned_to (array or string) -> { list, value } or { error };
// {} when it wasn't sent.
function normaliseAssignedTo(v) {
  if (v === undefined || v === null) return {};
  const list = parseAssignees(v);
  const unknown = list.find(n => !Object.prototype.hasOwnProperty.call(TECH_EMAILS, n));
  if (unknown) return { error: `Unknown technician: ${unknown}` };
  return { list, value: formatAssignees(list) };
}
// Compares sets, not strings. msg is null when nothing changed.
function assignmentChange(oldValue, newList, by) {
  const old = parseAssignees(oldValue);
  const added = newList.filter(n => !old.includes(n)), removed = old.filter(n => !newList.includes(n));
  let msg = null;
  if (added.length && removed.length) msg = `Added ${added.join(', ')}, removed ${removed.join(', ')} by ${by}`;
  else if (added.length) msg = `${old.length ? 'Added' : 'Assigned'} ${added.join(', ')} by ${by}`;
  else if (removed.length) msg = `Removed ${removed.join(', ')} by ${by}`;
  return { added, removed, msg };
}
// Demo service requests (FEAT-007) never send anything: no emails, no EEST
// sync, no activity log entries. Every send helper below checks this.
function isDemoSr(sr) { return !!(sr && sr.is_demo); }
// Client logins see their client's demo SRs only while its demo switch is on.
function srDemoVisible(alias = 'service_requests') {
  return `(NOT ${alias}.is_demo OR EXISTS (SELECT 1 FROM clients dc WHERE dc.id = ${alias}.client_id AND dc.portal_demo))`;
}
async function portalDemoOn(clientId) {
  return !!(await pool.query('SELECT 1 FROM clients WHERE id=$1 AND portal_demo', [clientId])).rowCount;
}

// "[CAMS] Assigned" email to each newly added tech only.
async function emailNewAssignees(sr, added, priority, token) {
  if (!token || !sr || isDemoSr(sr)) return;
  for (const tech of added) {
    const techEmailBody = `<h2>You've been assigned a Service Request</h2><p><strong>SR ID:</strong> ${sr.sr_id}</p><p><strong>Subject:</strong> ${sr.subject}</p><p><strong>Client:</strong> ${sr.client}</p><p><strong>Site:</strong> ${sr.site}</p><p><strong>Priority:</strong> ${priority || sr.priority}</p><hr><p>View in CAMS: <a href="${process.env.APP_URL || "https://e-tech-cams.up.railway.app"}">Open Dashboard</a></p>`;
    await sendSrEmail(TECH_EMAILS[tech], `[CAMS] Assigned: ${sr.sr_id} — ${sr.subject}`, techEmailBody, sr, `Bearer ${token}`);
  }
}

// Client-facing SR emails: every SR value is escaped; internal notes are never included.
const isRealTech = name => typeof name === 'string' && name.trim() !== '' && name.trim() !== 'Unassigned';
function srClientEmailHtml(heading, rows, closing) {
  const appUrl = process.env.APP_URL || "https://e-tech-cams.up.railway.app";
  return `<h2>${escapeHtml(heading)}</h2>` +
    rows.map(([label, value]) => `<p><strong>${label}:</strong> ${escapeHtml(value == null || value === '' ? '—' : value)}</p>`).join('') +
    (closing ? `<p>${escapeHtml(closing)}</p>` : '') +
    `<hr><p>View in CAMS: <a href="${appUrl}">Open CAMS</a></p>`;
}
function notifyRequestReceived(sr, token) {
  if (!sr || !sr.client_id || isDemoSr(sr)) return Promise.resolve(0);
  return notifyClientUsers(sr.client_id, `[CAMS] Request received: ${sr.sr_id} — ${sr.subject}`,
    srClientEmailHtml(`Request received: ${sr.sr_id}`, [['SR ID', sr.sr_id], ['Subject', sr.subject], ['Site', sr.site], ['Priority', sr.priority]],
      'E-Tech has been notified and will assign a technician.'), token, sr);
}
function notifyTechnicianAssigned(sr, tech, priority, token) {
  if (!sr || !sr.client_id || !isRealTech(tech) || isDemoSr(sr)) return Promise.resolve(0);
  return notifyClientUsers(sr.client_id, `[CAMS] Technician assigned: ${sr.sr_id} — ${sr.subject}`,
    srClientEmailHtml(`Technician assigned: ${sr.sr_id}`, [['SR ID', sr.sr_id], ['Subject', sr.subject], ['Site', sr.site], ['Priority', priority || sr.priority], [tech.includes(',') ? 'Technicians' : 'Technician', tech]],
      `${tech} from E-Tech ${tech.includes(',') ? 'have' : 'has'} been assigned to your request.`), token, sr);
}

// ============================================================
// AUTH MIDDLEWARE
// ============================================================

// client_admin/client_user tokens (the new per-person client accounts) only
// carry {id, role} — never client_id or zone access — so that revoking a
// sub-user's zone access, or disabling their account, takes effect on their
// very next request instead of waiting up to 42 days for their token to
// expire. This looks up their current client_id/zones/status fresh from the
// DB on every request. Staff token shapes (admin, technician) already carry
// client_id directly in the token and are left untouched — they don't hit
// the DB here at all.
const PASSWORD_CHANGED = Symbol('password changed');

// FEAT-008: a client user's name, "First Last"; the email only if a name is
// somehow missing. Names are required when inviting and asked once of
// existing users (name_required).
const NAME_MAX = 80;
function personName(u) {
  const full = [u && u.first_name, u && u.last_name].map(s => String(s || '').trim()).filter(Boolean).join(' ');
  return full || String((u && u.email) || '');
}
function nameRequired(u) {
  return !!u && (u.role === 'client_admin' || u.role === 'client_user') && !(String(u.first_name || '').trim() && String(u.last_name || '').trim());
}
// { first_name, last_name } from a request body, or an error message.
function readPersonName(body) {
  const first = typeof body?.first_name === 'string' ? body.first_name.trim() : '';
  const last = typeof body?.last_name === 'string' ? body.last_name.trim() : '';
  if (!first || !last) return { error: 'First and last name are required' };
  if (first.length > NAME_MAX || last.length > NAME_MAX) return { error: `Names can be up to ${NAME_MAX} characters` };
  return { first_name: first, last_name: last };
}
// The name of the CAMS user with this email, or a name made from the email.
async function nameForEmail(email) {
  if (!email) return '';
  try {
    const u = (await pool.query('SELECT email, first_name, last_name FROM users WHERE LOWER(email)=LOWER($1)', [email])).rows[0];
    if (u && String(u.first_name || '').trim()) return personName(u);
  } catch (err) { /* fall back below */ }
  return nameFromEmail(email);
}

async function loadFreshUserPermissions(decoded) {
  const result = await pool.query('SELECT id,email,client_id,role,status,password_changed_at,first_name,last_name FROM users WHERE id=$1', [decoded.id]);
  const u = result.rows[0];
  if (!u || u.status !== 'active') return null;
  // A password reset signs out every session issued before it.
  if (u.password_changed_at && (decoded.iat || 0) * 1000 < new Date(u.password_changed_at).getTime()) return PASSWORD_CHANGED;
  // username stays the email (SR ownership and logs match on it); name is
  // what's shown wherever the person appears (FEAT-008).
  const user = { id: u.id, username: u.email, email: u.email, client_id: u.client_id, role: u.role, first_name: u.first_name || '', last_name: u.last_name || '', name: personName(u) };
  if (u.role === 'client_user') {
    const zoneRows = await pool.query('SELECT z.name FROM user_zone_access uza JOIN zones z ON z.id=uza.zone_id WHERE uza.user_id=$1', [u.id]);
    user.zones = zoneRows.rows.map(r => r.name);
  }
  return user;
}

async function authMiddleware(req, res, next) {
  // Already checked against the EEST integration key (eestPassthrough).
  if (req.eestIntegration) { req.user = req.eestIntegration; return next(); }
  const authHeader = req.headers.authorization;
  if (!authHeader) {
    return res.status(401).json({ error: 'No token provided' });
  }

  const token = authHeader.split(' ')[1];
  if (!token) {
    return res.status(401).json({ error: 'Invalid token format' });
  }

  let decoded;
  try {
    decoded = jwt.verify(token, process.env.JWT_SECRET);
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }

  // The shared KFTL/KWL/PAJ logins (role 'client') have been retired — every
  // client now signs in with their own invited account. Old shared-login
  // tokens are refused so those sessions end instead of lingering for up to
  // 42 days.
  if (decoded.role === 'client') {
    return res.status(401).json({ error: 'Shared client logins have been retired — sign in with your invited email account.' });
  }

  if (decoded.role === 'client_admin' || decoded.role === 'client_user') {
    let user;
    try {
      user = await loadFreshUserPermissions(decoded);
    } catch (err) {
      // A database hiccup is not a reason to sign the person out.
      return res.status(503).json({ error: 'Service temporarily unavailable' });
    }
    if (user === PASSWORD_CHANGED) return res.status(401).json({ error: 'Your password was changed.' });
    if (!user) return res.status(401).json({ error: 'Account no longer active' });
    req.user = user;
  } else {
    req.user = decoded;
  }
  next();
}

// Applied to any list endpoint whose rows carry a `zone` column — a
// client_user only sees rows in the zone(s) their client_admin assigned
// them. client_admin (whole-client access) and every other role are
// unaffected, since only client_user tokens ever populate req.user.zones.
function filterByZoneAccess(rows, req) {
  if (req.user.role !== 'client_user' || !req.user.zones) return rows;
  return rows.filter(r => req.user.zones.includes(r.zone));
}
// FEAT-012: software has a site now, but a site-limited client user also keeps seeing software with
// no site (everything they could see before).
function filterSoftwareAccess(rows, req) {
  if (req.user.role !== 'client_user' || !req.user.zones) return rows;
  return rows.filter(r => !r.zone || req.user.zones.includes(r.zone));
}

// client_admin/client_user may update an asset's status and comments only —
// the same thing the old shared client logins could do. Every other field
// stays E-Tech-staff-only. The asset must belong to their client, and a
// client_user may only touch assets in the zone(s) assigned to them.
// Admin and technician requests pass through untouched.
const CLIENT_EDITABLE_ASSET_TABLES = ['cameras', 'doors', 'servers', 'storage', 'switches', 'intrusion', 'stations', 'monitors', 'other_equipment', 'software'];

async function blockAssetEdit(req, res, next) {
  if (req.user.role !== 'client_admin' && req.user.role !== 'client_user') return next();

  const table = req.path.split('/')[2]; // '/api/<table>/:id[/comment]'
  if (!CLIENT_EDITABLE_ASSET_TABLES.includes(table)) {
    return res.status(403).json({ error: 'Not authorized' });
  }

  // Drop everything except status and comments before the route sees it.
  req.body = { status: req.body?.status, comments: req.body?.comments };

  try {
    // FEAT-012: software has a site too; software with no site stays open to all the client's users.
    const result = await pool.query(`SELECT client_id, zone FROM ${table} WHERE id=$1`, [req.params.id]);
    const asset = result.rows[0];
    if (!asset || asset.client_id !== req.user.client_id) {
      return res.status(404).json({ error: 'Asset not found' });
    }
    if (req.user.role === 'client_user' && !(table === 'software' && !asset.zone) && !(req.user.zones || []).includes(asset.zone)) {
      return res.status(404).json({ error: 'Asset not found' });
    }
    next();
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
}

function isClientAccount(req) {
  return req.user.role === 'client_admin' || req.user.role === 'client_user';
}

// FEAT-021: client admins and client users change several assets' status (Online/Offline) from
// the asset tables in one request. Each change is checked with the same rules as the asset's own
// update (their client's assets; a client user only at their sites) and logged; a failed change
// is reported on its row and the rest still save. Staff edit as before.
const STATUS_EDIT_TABLES = ['cameras', 'doors', 'servers', 'storage', 'switches', 'intrusion', 'stations', 'monitors'];
app.post('/api/assets/status', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Not authorized' });
  const changes = Array.isArray(req.body?.changes) ? req.body.changes.slice(0, 500) : null;
  if (!changes) return res.status(400).json({ error: 'changes must be a list' });
  const results = [];
  for (const c of changes) {
    const table = String(c?.table || ''), id = Number(c?.id), status = c?.status;
    const out = { table, id: c?.id, ok: false };
    try {
      if (!STATUS_EDIT_TABLES.includes(table) || !Number.isInteger(id)) { out.error = 'Not authorized'; results.push(out); continue; }
      if (status !== 'Online' && status !== 'Offline') { out.error = 'Status must be Online or Offline'; results.push(out); continue; }
      const asset = (await pool.query(`SELECT name, client_id, zone, status FROM ${table} WHERE id=$1`, [id])).rows[0];
      if (!asset || asset.client_id !== req.user.client_id || (req.user.role === 'client_user' && !(req.user.zones || []).includes(asset.zone))) { out.error = 'Asset not found'; results.push(out); continue; }
      if (asset.status !== status) {
        await pool.query(`UPDATE ${table} SET status=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND client_id=$3`, [status, id, req.user.client_id]);
        await logActivity(asset.client_id, req.user.username, 'Updated', `${EEST_ASSET_LABEL[table]} ${asset.name || id} status set to ${status} (${await getClientNameById(asset.client_id)})`);
      }
      out.ok = true; out.status = status;
    } catch (err) { out.error = err.message; }
    results.push(out);
  }
  res.json({ results });
});

const loginRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many login attempts. Try again in a few minutes.' },
  // FEAT-014: a client account that's locked out is logged (once per 15 minutes).
  handler: (req, res, next, options) => { noteLockout(req).catch(() => {}); res.status(options.statusCode).json(options.message); }
});
const lockoutLogged = new Map();
async function noteLockout(req) {
  const email = typeof req.body?.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  if (!email.includes('@') || !dbConnected) return;
  const now = Date.now();
  for (const [k, t] of lockoutLogged) if (now - t > 15 * 60 * 1000) lockoutLogged.delete(k);
  if (lockoutLogged.has(email)) return;
  const u = (await pool.query("SELECT id, email, client_id FROM users WHERE email=$1 AND role IN ('client_admin','client_user')", [email])).rows[0];
  if (!u) return;
  lockoutLogged.set(email, now);
  await logActivity(u.client_id, u.email, 'Locked out', 'Too many sign-in attempts: signing in is paused for 15 minutes', { actor: 'client' });
}

// FEAT-013: two-factor steps and settings have their own allowance, so the code step doesn't use up
// the password sign-in's. Each sign-in attempt also allows only 5 wrong codes.
const twoFactorRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Try again in a few minutes.' }
});

const inviteRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Try again in a few minutes.' }
});

// Forgot password and reset links (kept apart from the invite counter).
const passwordResetRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Try again in a few minutes.' }
});

// ============================================================
// HEALTH CHECK
// ============================================================

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', db: dbConnected ? 'connected' : 'disconnected' });
});

// ============================================================
// AUTH
// ============================================================

// ============================================================
// TWO-FACTOR SIGN-IN FOR CLIENT ACCOUNTS (FEAT-013)
// ============================================================
// Client admins must use it; client users may turn it on (or their client admin can require it for
// the whole team). Staff (Microsoft, or the staff password logins) are not affected.
// Two methods: a 6-digit code emailed after the password (the default: works 10 minutes, once), or
// an authenticator app (TOTP, RFC 6238) with 10 one-time recovery codes. "Trust this device for
// 30 days" sets an httpOnly cookie for that browser, ended by a password change, a reset or "sign
// out trusted devices" (users.twofa_trust_epoch goes up). Codes are stored only as keyed hashes,
// authenticator secrets only encrypted (AES-256-GCM); neither is ever logged or shown again.
// A password reset or an invite never skips it. Every event goes to the activity log.

const TWO_FACTOR_SCHEMA = [
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_method TEXT`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_secret_enc TEXT`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_pending_enc TEXT`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_recovery JSONB`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_trust_epoch INTEGER NOT NULL DEFAULT 0`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_set_at TIMESTAMP`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_last_step BIGINT`,
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS require_2fa_users BOOLEAN NOT NULL DEFAULT false`,
  `CREATE TABLE IF NOT EXISTS twofa_challenges (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL,
    method TEXT NOT NULL,
    code_hash TEXT,
    code_expires_at TIMESTAMP,
    attempts INTEGER NOT NULL DEFAULT 0,
    sends INTEGER NOT NULL DEFAULT 0,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS twofa_challenges_user_idx ON twofa_challenges (user_id)`,
];

const TWOFA_CODE_MINUTES = 10;
const TWOFA_MAX_ATTEMPTS = 5;
const TWOFA_MAX_SENDS = 5;
const TWOFA_TRUST_DAYS = 30;
const TWOFA_RECOVERY_COUNT = 10;
const TWOFA_ISSUER = 'CAMS (E-Tech)';

// The key for secrets and code hashes: TWOFA_ENCRYPTION_KEY if set, else derived from JWT_SECRET.
function twoFactorKey() {
  return crypto.createHash('sha256').update('cams-2fa|' + (process.env.TWOFA_ENCRYPTION_KEY || process.env.JWT_SECRET || '')).digest();
}
const twoFactorHash = (...parts) => crypto.createHmac('sha256', twoFactorKey()).update(parts.join('|')).digest('hex');
function twoFactorEncrypt(text) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv('aes-256-gcm', twoFactorKey(), iv);
  const enc = Buffer.concat([c.update(String(text), 'utf8'), c.final()]);
  return ['v1', iv.toString('base64'), c.getAuthTag().toString('base64'), enc.toString('base64')].join(':');
}
function twoFactorDecrypt(blob) {
  try {
    const [v, iv, tag, data] = String(blob || '').split(':');
    if (v !== 'v1') return null;
    const d = crypto.createDecipheriv('aes-256-gcm', twoFactorKey(), Buffer.from(iv, 'base64'));
    d.setAuthTag(Buffer.from(tag, 'base64'));
    return Buffer.concat([d.update(Buffer.from(data, 'base64')), d.final()]).toString('utf8');
  } catch (err) { return null; }
}

// --- TOTP (RFC 6238: SHA-1, 6 digits, 30 seconds) ---
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const byte of buf) { value = (value << 8) | byte; bits += 8; while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  const clean = String(str || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = 0, value = 0; const out = [];
  for (const ch of clean) { value = (value << 5) | B32.indexOf(ch); bits += 5; if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; } }
  return Buffer.from(out);
}
function totpAt(secretB32, step) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', base32Decode(secretB32)).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1000000).padStart(6, '0');
}
// The matching time step (one either side allowed for clock drift), or null.
function totpStep(secretB32, code, lastStep) {
  const now = Math.floor(Date.now() / 30000);
  for (const s of [now, now - 1, now + 1]) {
    if (lastStep != null && s <= Number(lastStep)) continue;
    const want = totpAt(secretB32, s);
    if (want.length === code.length && crypto.timingSafeEqual(Buffer.from(want), Buffer.from(code))) return s;
  }
  return null;
}

// "ABCD-EFGH": 8 characters from an alphabet without look-alikes.
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
function newRecoveryCodes() {
  const codes = [];
  for (let i = 0; i < TWOFA_RECOVERY_COUNT; i++) {
    let s = '';
    for (const b of crypto.randomBytes(8)) s += RECOVERY_ALPHABET[b % RECOVERY_ALPHABET.length];
    codes.push(s.slice(0, 4) + '-' + s.slice(4));
  }
  return codes;
}
const normaliseRecovery = c => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
const recoveryHash = (userId, code) => twoFactorHash('recovery', userId, normaliseRecovery(code));

function maskEmail(email) {
  const [local, domain] = String(email || '').split('@');
  if (!domain) return '';
  return (local.length <= 2 ? local[0] + '*' : local[0] + '*'.repeat(Math.min(6, local.length - 2)) + local[local.length - 1]) + '@' + domain;
}

async function twoFactorRequired(u) {
  if (u.role === 'client_admin') return true;
  if (u.role !== 'client_user') return false;
  const c = (await pool.query('SELECT require_2fa_users FROM clients WHERE id=$1', [u.client_id])).rows[0];
  return !!(c && c.require_2fa_users);
}

// --- Trusted devices: one httpOnly cookie per account and browser ---
function readCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
const trustCookieName = u => `cams_trust_${u.id}`;
function isTrustedDevice(req, u) {
  const v = readCookies(req)[trustCookieName(u)];
  if (!v) return false;
  try {
    const t = jwt.verify(v, process.env.JWT_SECRET);
    return t.t === 'trust' && t.uid === u.id && t.ep === (u.twofa_trust_epoch || 0);
  } catch (err) { return false; }
}
function setTrustCookie(req, res, u) {
  const v = jwt.sign({ t: 'trust', uid: u.id, ep: u.twofa_trust_epoch || 0 }, process.env.JWT_SECRET, { expiresIn: `${TWOFA_TRUST_DAYS}d` });
  res.append('Set-Cookie', `${trustCookieName(u)}=${encodeURIComponent(v)}; Max-Age=${TWOFA_TRUST_DAYS * 86400}; Path=/api/auth; HttpOnly; SameSite=Strict${req.secure ? '; Secure' : ''}`);
}

// --- Challenges: one sign-in (or setup) attempt, identified by a random token the browser holds ---
async function newChallenge(u, purpose, method) {
  const token = crypto.randomBytes(32).toString('base64url');
  const row = (await pool.query(
    `INSERT INTO twofa_challenges (user_id, token_hash, purpose, method, expires_at) VALUES ($1, $2, $3, $4, NOW() + INTERVAL '${TWOFA_CODE_MINUTES + 5} minutes') RETURNING id`,
    [u.id, crypto.createHash('sha256').update(token).digest('hex'), purpose, method])).rows[0];
  // Older open attempts for this person stop working.
  await pool.query('UPDATE twofa_challenges SET used_at = NOW() WHERE user_id=$1 AND id<>$2 AND used_at IS NULL', [u.id, row.id]);
  return { id: row.id, token };
}
async function findChallenge(token) {
  if (typeof token !== 'string' || !token) return null;
  const c = (await pool.query(
    'SELECT * FROM twofa_challenges WHERE token_hash=$1 AND used_at IS NULL AND expires_at > NOW()',
    [crypto.createHash('sha256').update(token).digest('hex')])).rows[0];
  return c && c.attempts < TWOFA_MAX_ATTEMPTS ? c : null;
}

// Emails a new 6-digit code for the challenge (the earlier one stops working). False when it
// couldn't be sent.
async function sendTwoFactorCode(u, challengeId) {
  const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
  const r = await pool.query(
    `UPDATE twofa_challenges SET code_hash=$2, code_expires_at = NOW() + INTERVAL '${TWOFA_CODE_MINUTES} minutes', sends = sends + 1 WHERE id=$1 AND sends < ${TWOFA_MAX_SENDS} RETURNING id`,
    [challengeId, twoFactorHash('email', challengeId, code)]);
  if (!r.rowCount) return false;
  const graphToken = await getValidGraphToken().catch(() => null);
  if (!graphToken) { console.error('Cannot send a sign-in code: no Graph token for the shared mailbox'); return false; }
  const body = `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2937;line-height:1.5;">
<p>Your CAMS sign-in code is:</p>
<p style="font-size:28px;font-weight:700;letter-spacing:6px;margin:8px 0;">${code}</p>
<p>It works for ${TWOFA_CODE_MINUTES} minutes, once. If you didn't just try to sign in to CAMS, change your password and tell E-Tech.</p>
<p>E-Tech Systems Support</p>
</div>`;
  return sendEmailNotification(u.email, 'Your CAMS sign-in code', body, `Bearer ${graphToken}`);
}

// After the password (sign-in, invite or reset): answers with a challenge when a code is needed,
// and returns true; false when the person can be signed in straight away.
async function startTwoFactor(req, res, u, purpose) {
  if (u.role !== 'client_admin' && u.role !== 'client_user') return false;
  const enabled = u.twofa_method === 'email' || u.twofa_method === 'app';
  const required = await twoFactorRequired(u);
  if (!enabled && !required) return false;
  if (enabled && isTrustedDevice(req, u)) {
    await logActivity(u.client_id, u.email, '2FA', 'Signed in on a trusted device (no code needed)');
    return false;
  }
  // Not set up yet but required: set up with an emailed code (confirming it turns it on).
  const method = enabled ? u.twofa_method : 'email';
  const ch = await newChallenge(u, enabled ? purpose : 'setup', method);
  if (method === 'email' && !(await sendTwoFactorCode(u, ch.id))) {
    res.status(503).json({ error: "We couldn't email your sign-in code. Try again in a few minutes." });
    return true;
  }
  if (!enabled) await logActivity(u.client_id, u.email, '2FA', 'Asked to set up two-factor sign-in (code emailed)');
  res.json({ twofa_required: true, challenge: ch.token, method, setup: !enabled, email_hint: method === 'email' ? maskEmail(u.email) : undefined });
  return true;
}

// The signed-in answer for a client account (as the password sign-in has always given).
async function clientSignIn(u, note) {
  const token = jwt.sign({ id: u.id, role: u.role }, process.env.JWT_SECRET, { expiresIn: '42d' });
  const clientName = await getClientNameById(u.client_id);
  await logActivity(u.client_id, u.email, 'Login', `${u.role === 'client_admin' ? 'Client admin' : 'Client user'} logged in${note ? ' ' + note : ''}`);
  return { token, onboarding_required: onboardingRequired(u), name_required: nameRequired(u), user: { id: u.id, username: u.email, email: u.email, first_name: u.first_name || '', last_name: u.last_name || '', name: personName(u), client_id: u.client_id, client_name: clientName, role: u.role, photo_url: null } };
}

// Checks a code against a challenge: { ok, how } or { error }. Wrong codes count towards the limit.
async function checkTwoFactorCode(ch, u, rawCode) {
  const code = String(rawCode || '').trim();
  const digits = code.replace(/\s+/g, '');
  let how = null;
  if (/^\d{6}$/.test(digits)) {
    if (ch.method === 'email') {
      if (ch.code_hash && ch.code_expires_at && new Date(ch.code_expires_at) > new Date()) {
        const want = Buffer.from(ch.code_hash), got = Buffer.from(twoFactorHash('email', ch.id, digits));
        if (want.length === got.length && crypto.timingSafeEqual(want, got)) how = 'email code';
      }
    } else if (ch.method === 'app') {
      const secret = twoFactorDecrypt(u.twofa_secret_enc);
      const step = secret ? totpStep(secret, digits, u.twofa_last_step) : null;
      if (step != null) { await pool.query('UPDATE users SET twofa_last_step=$2 WHERE id=$1', [u.id, step]); how = 'authenticator app'; }
    }
  } else if (normaliseRecovery(code).length === 8 && u.twofa_method === 'app') {
    // A recovery code works once: it's taken off the list as it's used.
    const h = recoveryHash(u.id, code);
    const r = await pool.query(
      `UPDATE users SET twofa_recovery = (SELECT COALESCE(jsonb_agg(x), '[]'::jsonb) FROM jsonb_array_elements_text(twofa_recovery) x WHERE x <> $2)
       WHERE id=$1 AND twofa_recovery ? $2 RETURNING jsonb_array_length(twofa_recovery) AS left`, [u.id, h]);
    if (r.rowCount) how = `recovery code (${r.rows[0].left} left)`;
  }
  if (how) return { ok: true, how };
  const a = await pool.query('UPDATE twofa_challenges SET attempts = attempts + 1 WHERE id=$1 RETURNING attempts', [ch.id]);
  const left = TWOFA_MAX_ATTEMPTS - (a.rows[0] ? a.rows[0].attempts : TWOFA_MAX_ATTEMPTS);
  await logActivity(u.client_id, u.email, '2FA', 'Wrong two-factor code entered');
  if (left <= 0) {
    await pool.query('UPDATE twofa_challenges SET used_at = NOW() WHERE id=$1', [ch.id]);
    await logActivity(u.client_id, u.email, 'Locked out', 'Too many wrong two-factor codes: that sign-in was stopped');
    return { error: 'Too many wrong codes. Start again.', restart: true };
  }
  return { error: `That code isn't right${ch.method === 'email' ? ' or has expired' : ''}. ${left} ${left === 1 ? 'try' : 'tries'} left.` };
}

// POST { challenge, code, trust } — the second step of signing in (or of an invite or reset).
app.post('/api/auth/login/2fa', twoFactorRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const b = req.body || {};
  try {
    const ch = await findChallenge(b.challenge);
    if (!ch || !['login', 'setup'].includes(ch.purpose)) return res.status(410).json({ error: 'This sign-in has expired. Start again.', restart: true });
    const u = (await pool.query('SELECT * FROM users WHERE id=$1', [ch.user_id])).rows[0];
    if (!u || u.status !== 'active') return res.status(410).json({ error: 'This sign-in has expired. Start again.', restart: true });
    const result = await checkTwoFactorCode(ch, u, b.code);
    if (!result.ok) return res.status(result.restart ? 410 : 401).json({ error: result.error, restart: !!result.restart });
    await pool.query('UPDATE twofa_challenges SET used_at = NOW() WHERE id=$1', [ch.id]);
    if (ch.purpose === 'setup') {
      await pool.query("UPDATE users SET twofa_method='email', twofa_set_at=NOW() WHERE id=$1 AND twofa_method IS NULL", [u.id]);
      await logActivity(u.client_id, u.email, '2FA', 'Two-factor sign-in set up (emailed code)');
      u.twofa_method = u.twofa_method || 'email';
    }
    if (b.trust === true) {
      setTrustCookie(req, res, u);
      await logActivity(u.client_id, u.email, '2FA', `Trusted this device for ${TWOFA_TRUST_DAYS} days`);
    }
    res.json(await clientSignIn(u, `with a two-factor code (${result.how})`));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST { challenge } — email a new code (the earlier one stops working; up to 5 a sign-in).
app.post('/api/auth/login/2fa/resend', twoFactorRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const ch = await findChallenge(req.body && req.body.challenge);
    if (!ch || ch.method !== 'email' || !['login', 'setup'].includes(ch.purpose)) return res.status(410).json({ error: 'This sign-in has expired. Start again.', restart: true });
    const u = (await pool.query('SELECT * FROM users WHERE id=$1', [ch.user_id])).rows[0];
    if (!u || u.status !== 'active') return res.status(410).json({ error: 'This sign-in has expired. Start again.', restart: true });
    if (!(await sendTwoFactorCode(u, ch.id))) return res.status(429).json({ error: "We can't send another code right now. Start again in a few minutes." });
    await logActivity(u.client_id, u.email, '2FA', 'Sign-in code emailed again');
    res.json({ success: true, email_hint: maskEmail(u.email) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// --- The signed-in person's own settings (client accounts) ---
function clientAccountOnly(req, res) {
  if (req.user.role === 'client_admin' || req.user.role === 'client_user') return true;
  res.status(403).json({ error: 'For client accounts' });
  return false;
}
async function myTwoFactor(userId) {
  return (await pool.query('SELECT * FROM users WHERE id=$1', [userId])).rows[0];
}
async function passwordOk(u, password) {
  return typeof password === 'string' && password.length > 0 && bcrypt.compare(password, u.password_hash || '');
}

app.get('/api/me/2fa', authMiddleware, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    const required = await twoFactorRequired(u);
    res.json({
      method: u.twofa_method || null, set_at: u.twofa_set_at || null, required,
      required_by: u.role === 'client_admin' ? 'client_admin' : required ? 'team' : null,
      recovery_left: u.twofa_method === 'app' && Array.isArray(u.twofa_recovery) ? u.twofa_recovery.length : null,
      email_hint: maskEmail(u.email),
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Turn on, or switch to, emailed codes: a code is emailed; confirming it does the change.
app.post('/api/me/2fa/email/start', authMiddleware, twoFactorRateLimit, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    const ch = await newChallenge(u, 'enrol-email', 'email');
    if (!(await sendTwoFactorCode(u, ch.id))) return res.status(503).json({ error: "We couldn't email the code. Try again in a few minutes." });
    res.json({ challenge: ch.token, email_hint: maskEmail(u.email) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/me/2fa/email/confirm', authMiddleware, twoFactorRateLimit, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const ch = await findChallenge(req.body && req.body.challenge);
    if (!ch || ch.purpose !== 'enrol-email' || ch.user_id !== req.user.id) return res.status(410).json({ error: 'That code has expired. Start again.', restart: true });
    const u = await myTwoFactor(req.user.id);
    const result = await checkTwoFactorCode(ch, u, req.body.code);
    if (!result.ok) return res.status(result.restart ? 410 : 401).json({ error: result.error, restart: !!result.restart });
    await pool.query('UPDATE twofa_challenges SET used_at = NOW() WHERE id=$1', [ch.id]);
    await pool.query("UPDATE users SET twofa_method='email', twofa_secret_enc=NULL, twofa_pending_enc=NULL, twofa_recovery=NULL, twofa_last_step=NULL, twofa_set_at=NOW() WHERE id=$1", [u.id]);
    await logActivity(u.client_id, u.email, '2FA', u.twofa_method === 'app' ? 'Switched two-factor sign-in to emailed codes' : 'Two-factor sign-in turned on (emailed codes)');
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Authenticator app: a new secret (kept encrypted until confirmed), shown this once for the QR code.
app.post('/api/me/2fa/app/start', authMiddleware, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    const secret = base32Encode(crypto.randomBytes(20));
    await pool.query('UPDATE users SET twofa_pending_enc=$2 WHERE id=$1', [u.id, twoFactorEncrypt(secret)]);
    const label = encodeURIComponent(`${TWOFA_ISSUER}:${u.email}`);
    res.json({ secret: secret.replace(/(.{4})/g, '$1 ').trim(), uri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(TWOFA_ISSUER)}&algorithm=SHA1&digits=6&period=30` });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/me/2fa/app/confirm', authMiddleware, twoFactorRateLimit, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    const secret = twoFactorDecrypt(u.twofa_pending_enc);
    if (!secret) return res.status(410).json({ error: 'Start the authenticator setup again.', restart: true });
    const code = String((req.body && req.body.code) || '').replace(/\s+/g, '');
    const step = /^\d{6}$/.test(code) ? totpStep(secret, code, null) : null;
    if (step == null) { await logActivity(u.client_id, u.email, '2FA', 'Wrong code while setting up the authenticator app'); return res.status(401).json({ error: "That code isn't right. Check the time on your phone and try the newest code." }); }
    const codes = newRecoveryCodes();
    await pool.query("UPDATE users SET twofa_method='app', twofa_secret_enc=twofa_pending_enc, twofa_pending_enc=NULL, twofa_recovery=$2, twofa_last_step=$3, twofa_set_at=NOW() WHERE id=$1",
      [u.id, JSON.stringify(codes.map(c => recoveryHash(u.id, c))), step]);
    await logActivity(u.client_id, u.email, '2FA', u.twofa_method === 'email' ? 'Switched two-factor sign-in to the authenticator app' : 'Two-factor sign-in turned on (authenticator app)');
    res.json({ success: true, recovery_codes: codes });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// New recovery codes (the old ones stop working). Needs the password.
app.post('/api/me/2fa/recovery-codes', authMiddleware, twoFactorRateLimit, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    if (u.twofa_method !== 'app') return res.status(400).json({ error: 'Recovery codes are for the authenticator app' });
    if (!(await passwordOk(u, req.body && req.body.password))) return res.status(401).json({ error: "That password isn't right" });
    const codes = newRecoveryCodes();
    await pool.query('UPDATE users SET twofa_recovery=$2 WHERE id=$1', [u.id, JSON.stringify(codes.map(c => recoveryHash(u.id, c)))]);
    await logActivity(u.client_id, u.email, '2FA', 'New recovery codes made (the old ones stopped working)');
    res.json({ recovery_codes: codes });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Turn it off: client users only, when their team doesn't require it. Needs the password.
app.post('/api/me/2fa/disable', authMiddleware, twoFactorRateLimit, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    if (await twoFactorRequired(u)) return res.status(403).json({ error: u.role === 'client_admin' ? 'Client admins must use two-factor sign-in' : 'Your organisation requires two-factor sign-in' });
    if (!(await passwordOk(u, req.body && req.body.password))) return res.status(401).json({ error: "That password isn't right" });
    await pool.query('UPDATE users SET twofa_method=NULL, twofa_secret_enc=NULL, twofa_pending_enc=NULL, twofa_recovery=NULL, twofa_last_step=NULL, twofa_set_at=NULL, twofa_trust_epoch = twofa_trust_epoch + 1 WHERE id=$1', [u.id]);
    await logActivity(u.client_id, u.email, '2FA', 'Two-factor sign-in turned off');
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Every trusted device asks for a code again.
app.post('/api/me/2fa/forget-devices', authMiddleware, async (req, res) => {
  if (!clientAccountOnly(req, res)) return;
  try {
    const u = await myTwoFactor(req.user.id);
    await pool.query('UPDATE users SET twofa_trust_epoch = twofa_trust_epoch + 1 WHERE id=$1', [u.id]);
    await logActivity(u.client_id, u.email, '2FA', 'Signed out of all trusted devices');
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// A client admin requires it for the whole team (client users).
app.put('/api/my-team/require-2fa', authMiddleware, async (req, res) => {
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Client admin only' });
  if (typeof (req.body && req.body.on) !== 'boolean') return res.status(400).json({ error: 'on must be true or false' });
  try {
    await pool.query('UPDATE clients SET require_2fa_users=$2 WHERE id=$1', [req.user.client_id, req.body.on]);
    await logActivity(req.user.client_id, req.user.email, '2FA', req.body.on ? 'Two-factor sign-in required for every user' : 'Two-factor sign-in no longer required for users (client admins still use it)');
    res.json({ success: true, require_2fa_users: req.body.on });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// E-Tech admins (and Operations Center's Portal users): reset someone's two-factor sign-in. They
// set it up again at their next sign-in if it's required, and trusted devices ask again.
app.post('/api/users/:id/reset-2fa', authMiddleware, requireAdmin, async (req, res) => {
  const id = parseReportId(req.params.id);
  if (!id) return res.status(404).json({ error: 'User not found' });
  try {
    const u = (await pool.query('SELECT id, email, client_id, role FROM users WHERE id=$1', [id])).rows[0];
    if (!u || (u.role !== 'client_admin' && u.role !== 'client_user')) return res.status(404).json({ error: 'User not found' });
    await pool.query('UPDATE users SET twofa_method=NULL, twofa_secret_enc=NULL, twofa_pending_enc=NULL, twofa_recovery=NULL, twofa_last_step=NULL, twofa_set_at=NULL, twofa_trust_epoch = twofa_trust_epoch + 1 WHERE id=$1', [u.id]);
    await pool.query('UPDATE twofa_challenges SET used_at = NOW() WHERE user_id=$1 AND used_at IS NULL', [u.id]);
    await logActivity(u.client_id, req.user.username, '2FA', `Two-factor sign-in reset for ${u.email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/auth/login', loginRateLimit, async (req, res) => {
  const { username, password } = req.body;

  if (username === process.env.ADMIN_USERNAME && password === process.env.ADMIN_PASSWORD) {
    const token = jwt.sign({ id: 1, username: process.env.ADMIN_USERNAME, client_id: null, role: 'admin' }, process.env.JWT_SECRET, { expiresIn: '42d' });
    await logActivity(1, process.env.ADMIN_USERNAME, 'Login', 'Admin logged in');
    return res.json({ token, user: { id: 1, username: process.env.ADMIN_USERNAME, client_id: null, client_name: null, role: 'admin', photo_url: null } });
  }

  if (username === process.env.TECH_USERNAME && password === process.env.TECH_PASSWORD) {
    const token = jwt.sign({ id: 3, username: process.env.TECH_USERNAME, client_id: null, role: 'technician' }, process.env.JWT_SECRET, { expiresIn: '42d' });
    await logActivity(1, process.env.TECH_USERNAME, 'Login', 'Technician logged in');
    return res.json({ token, user: { id: 3, username: process.env.TECH_USERNAME, client_id: null, client_name: null, role: 'technician', photo_url: null } });
  }

  // Per-person client accounts (client_admin / client_user) — email is the
  // username here. This is the only way clients sign in; the old shared
  // KFTL/KWL/PAJ logins have been retired.
  if (dbConnected && username && username.includes('@')) {
    try {
      const result = await pool.query('SELECT * FROM users WHERE email=$1', [username.toLowerCase()]);
      const u = result.rows[0];
      if (u && u.status === 'active') {
        const match = await bcrypt.compare(password || '', u.password_hash);
        if (match) {
          // FEAT-013: a code next, when two-factor sign-in is on or required (not on a trusted device).
          if (await startTwoFactor(req, res, u, 'login')) return;
          return res.json(await clientSignIn(u));
        }
      }
      // FEAT-014: failed sign-ins to a client account (the password itself is never logged).
      if (u && (u.role === 'client_admin' || u.role === 'client_user')) {
        await logActivity(u.client_id, u.email, 'Login failed', u.status === 'active' ? 'Sign-in failed: wrong password' : 'Sign-in failed: the account is disabled', { actor: 'client' });
      }
    } catch (err) {
      console.error('Client account login lookup failed:', err.message);
    }
  }

  res.status(401).json({ error: 'Invalid credentials' });
});

// ============================================================
// MICROSOFT LOGIN CALLBACK
// ============================================================

app.post('/api/auth/microsoft-callback', async (req, res) => {
  // Only the Microsoft token is trusted: who signed in comes from Graph's
  // /me for that token, never from the email, name or id in the body.
  const msToken = typeof req.body?.msToken === 'string' ? req.body.msToken : '';
  if (!msToken) return res.status(401).json({ error: 'Microsoft sign-in could not be verified.' });
  let me;
  try {
    me = (await axios.get('https://graph.microsoft.com/v1.0/me', { headers: { Authorization: `Bearer ${msToken}` } })).data;
  } catch (err) {
    return res.status(401).json({ error: 'Microsoft sign-in could not be verified.' });
  }
  const email = String(me?.mail || me?.userPrincipalName || '').trim();
  const msId = me?.id;
  const displayName = me?.displayName || '';
  if (!email || !msId) return res.status(401).json({ error: 'Microsoft sign-in could not be verified.' });

  // Microsoft login is restricted to E-Tech staff — clients always use their
  // manual username/password. Anyone outside the E-Tech domain is rejected
  // here rather than being silently logged in as a client.
  const isETechUser = email.toLowerCase().endsWith('@e-techsystemsja.com');
  if (!isETechUser) {
    return res.status(403).json({ error: 'Microsoft login is only available for E-Tech staff. Clients should use their username and password.' });
  }

  const emailName = email.split('@')[0] || '';
  const username = emailName.charAt(0).toUpperCase() + emailName.slice(1);
  // Every E-Tech staff member gets the same access on both the main dashboard
  // and the field app, via their own Microsoft account — no separate
  // "technician" role tier. Simpler than branching access by which app they
  // signed in from.
  const role = 'admin';

  let photoUrl = null;
  try {
    const photoResponse = await axios.get('https://graph.microsoft.com/v1.0/me/photo/$value', {
      headers: { Authorization: `Bearer ${msToken}` },
      responseType: 'arraybuffer'
    });
    const base64 = Buffer.from(photoResponse.data, 'binary').toString('base64');
    const contentType = photoResponse.headers['content-type'] || 'image/jpeg';
    photoUrl = `data:${contentType};base64,${base64}`;
  } catch (photoErr) {
    console.log('No profile photo available for ' + email + ' — Graph error: ' + (photoErr.response?.status || '') + ' ' + (photoErr.response?.data?.error?.message || photoErr.message));
  }

  // KNOWN LIMITATION: msToken (a live Microsoft Graph access token — mailbox
  // read/send included, see GRAPH_SCOPES) rides inside the CAMS JWT itself.
  // Anyone who gets hold of a leaked CAMS token doesn't just get CAMS access,
  // they get that staff member's mailbox too. Fixing this means moving the
  // Graph token to server-side storage keyed by user id (like graph_auth
  // already does for the shared mailbox) instead of embedding it — bigger
  // change than fits here, not done in this pass.
  const jwtToken = jwt.sign(
    { id: msId, username: username, email: email, client_id: null, role: role, msToken: msToken },
    process.env.JWT_SECRET,
    { expiresIn: '42d' }
  );

  await logActivity(1, username, 'Login', `Microsoft login — ${displayName ? displayName + ' ' : ''}<${email}> (${role})`);

  res.json({
    token: jwtToken,
    user: { id: msId, username: username, email: email, client_id: null, client_name: null, role: role, photo_url: photoUrl }
  });

  console.log(`✅ Microsoft login: ${username} (${email}) — Role: ${role}`);
});

// ============================================================
// DASHBOARD STATS
// ============================================================

app.get('/api/dashboard/stats', authMiddleware, async (req, res) => {
  if (!dbConnected) {
    return res.json({ health: 100, service_due: 0, service_overdue: 0, offline_devices: 0, open_srs: 0, total_devices: 0, online_devices: 0 });
  }
  
  try {
    let cameras, doors, servers, switches, srs;
    
    if (req.user.role === 'admin') {
      cameras = await pool.query('SELECT status, zone FROM cameras');
      doors = await pool.query('SELECT status, zone FROM doors');
      servers = await pool.query('SELECT status, zone FROM servers');
      switches = await pool.query('SELECT status, zone FROM switches');
      srs = await pool.query("SELECT status FROM service_requests WHERE status != 'Resolved' AND NOT is_demo");
    } else {
      const clientId = req.user.client_id;
      cameras = await pool.query('SELECT status, zone FROM cameras WHERE client_id = $1', [clientId]);
      doors = await pool.query('SELECT status, zone FROM doors WHERE client_id = $1', [clientId]);
      servers = await pool.query('SELECT status, zone FROM servers WHERE client_id = $1', [clientId]);
      switches = await pool.query('SELECT status, zone FROM switches WHERE client_id = $1', [clientId]);
      srs = await pool.query(`SELECT status FROM service_requests WHERE client_id = $1 AND status != 'Resolved' AND ${isEtechStaff(req) ? 'NOT is_demo' : srDemoVisible()}`, [clientId]);
    }

    // A client_user counts only devices in their zones, like the device lists.
    const devices = [cameras, doors, servers, switches].flatMap(r => filterByZoneAccess(r.rows, req));
    const isOnline = d => ['online', 'working'].includes(String(d.status || '').toLowerCase());
    const totalDevices = devices.length;
    const offline = devices.filter(d => !isOnline(d)).length;
    const online = totalDevices - offline;
    const health = totalDevices > 0 ? Math.round((online / totalDevices) * 100) : 100;
    const due = await serviceDueRows(req);

    res.json({ 
      health, 
      service_due: due.length,
      service_overdue: due.filter(r => r.overdue).length,
      offline_devices: offline, 
      open_srs: srs.rowCount, 
      total_devices: totalDevices, 
      online_devices: online 
    });
  } catch (err) {
    console.error('Dashboard stats error:', err);
    res.json({ health: 100, service_due: 0, service_overdue: 0, offline_devices: 0, open_srs: 0, total_devices: 0, online_devices: 0 });
  }
});

// Assets whose next_service_due has passed or falls within the next 14 days,
// scoped like the dashboard stats: admin sees every client, other roles only
// their client_id, and a client_user only their zones. Overdue (earliest) first.
async function serviceDueRows(req, days = 14) {
  const all = req.user.role === 'admin';
  const union = SERVICE_DUE_TABLES.map(t => `SELECT '${t}' AS type, id, name::text AS name, zone::text AS zone, client_id, next_service_due FROM ${t}
    WHERE next_service_due IS NOT NULL AND next_service_due <= CURRENT_DATE + ${Number(days)}${all ? '' : ' AND client_id = $1'}`).join('\n    UNION ALL ');
  const result = await pool.query(`SELECT s.type, s.id, s.name, s.zone, c.name AS client, s.next_service_due,
    s.next_service_due < CURRENT_DATE AS overdue
    FROM (${union}) s LEFT JOIN clients c ON c.id = s.client_id
    ORDER BY s.next_service_due, c.name, s.zone, s.name`, all ? [] : [req.user.client_id]);
  return withServiceDue(filterByZoneAccess(result.rows, req));
}

app.get('/api/dashboard/service-due', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    res.json((await serviceDueRows(req)).slice(0, 500));
  } catch (err) {
    console.error('Service due list error:', err);
    res.json([]);
  }
});

// ============================================================
// MOBILE APP (field-app.html), E-Tech staff only
// ============================================================

// GET /api/mobile/home — the Home figures. Open requests counts the way the
// dashboard does, Service due uses the dashboard's rows over 30 days instead of
// 14 (overdue included), and Warranties ending is the Reports page's list
// (the next 60 days). service_due_soon groups those devices by client and site;
// warranties_ending_list is that list, soonest first.
const MOBILE_SERVICE_DUE_DAYS = 30;
app.get('/api/mobile/home', authMiddleware, async (req, res) => {
  if (!isCamsStaff(req)) return res.status(403).json({ error: 'E-Tech staff only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const [srs, due, expiry] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS n FROM service_requests WHERE status != 'Resolved' AND NOT is_demo"),
      serviceDueRows({ user: { role: 'admin' } }, MOBILE_SERVICE_DUE_DAYS),
      loadExpiryItems(jamaicaToday())
    ]);
    const groups = new Map();
    for (const r of due) {   // earliest first
      const key = JSON.stringify([r.client, r.zone]);
      if (!groups.has(key)) groups.set(key, { client: r.client || '', site: r.zone || '', count: 0, due: r.next_service_due });
      groups.get(key).count++;
    }
    const ending = sortExpiryItems(expiry.items.filter(i => i.days_left >= 0 && i.days_left <= EXPIRY_WINDOW_DAYS));
    res.json({
      open_requests: srs.rows[0].n,
      service_due: due.length,
      warranties_ending: ending.length,
      service_due_soon: [...groups.values()],
      warranties_ending_list: ending.map(i => ({ name: i.name, type: i.type, client: i.client_name, site: i.site, label: i.label, expiry_date: i.expiry_date, days_left: i.days_left }))
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// GET /api/mobile/device-sources — serial, firmware and installed date that
// came with each device from Operations Center, for the device details.
app.get('/api/mobile/device-sources', authMiddleware, async (req, res) => {
  if (!isCamsStaff(req)) return res.status(403).json({ error: 'E-Tech staff only' });
  if (!dbConnected) return res.json([]);
  try {
    const rows = (await pool.query('SELECT asset_table AS type, asset_id AS id, serial, firmware, installed_on FROM eest_asset_sources')).rows;
    res.json(rows.map(r => ({ ...r, installed_on: exportDate(r.installed_on) || null })));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// CAMERAS
// ============================================================

app.get('/api/cameras', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM cameras WHERE client_id = $1 ORDER BY zone, name' : 'SELECT * FROM cameras ORDER BY zone, name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withCameraLogin(withServiceDue(filterByZoneAccess(result.rows, req)), req));
  } catch (err) {
    res.json([]);
  }
});

// Camera login (login_username, login_password) is for E-Tech staff only
// (admins and technicians): removed from camera rows sent to any other role,
// so client accounts never get it. Pass no req to remove it always (exports).
const isCamsStaff = req => !!(req && req.user && (req.user.role === 'admin' || req.user.role === 'technician'));
function withCameraLogin(rows, req) {
  if (isCamsStaff(req)) return rows;
  rows.forEach(r => { delete r.login_username; delete r.login_password; });
  return rows;
}

// The purchase_date columns on asset tables are kept but unused (no route reads or writes them).
// MACs with 12 hex digits are stored as XX:XX:XX:XX:XX:XX; anything else is kept
// (trimmed) so partial or odd values aren't lost. undefined/null pass through.
function formatMac(v) {
  if (v === undefined || v === null) return v;
  const s = String(v).trim();
  const hex = s.replace(/[^0-9a-f]/gi, '');
  return hex.length === 12 ? hex.toUpperCase().match(/../g).join(':') : s;
}

// Next Service Due (preventive maintenance). Clients can see it; only staff
// (admin, technician) can change it. This runs after blockAssetEdit and reads
// the field from staff requests only, so a client's value is ignored even if
// sent. Empty clears it; anything else must be a readable date.
function readNextServiceDue(req, res, next) {
  req.nextServiceDue = undefined;
  const isStaff = req.user.role === 'admin' || req.user.role === 'technician';
  if (isStaff && req.body && Object.prototype.hasOwnProperty.call(req.body, 'next_service_due')) {
    const v = req.body.next_service_due;
    if (v === null || String(v).trim() === '') req.nextServiceDue = null;
    else {
      req.nextServiceDue = parseExpiryDate(v);
      if (!req.nextServiceDue) return res.status(400).json({ error: 'Next Service Due must be a date (YYYY-MM-DD)' });
    }
  }
  next();
}

async function saveNextServiceDue(req, table, id, clientId) {
  if (req.nextServiceDue === undefined) return;
  await pool.query(`UPDATE ${table} SET next_service_due=$1 WHERE id=$2${clientId ? ' AND client_id=$3' : ''}`,
    clientId ? [req.nextServiceDue, id, clientId] : [req.nextServiceDue, id]);
}

// next_service_due goes out as YYYY-MM-DD (null if not set).
function withServiceDue(rows) {
  rows.forEach(r => { if ('next_service_due' in r) r.next_service_due = exportDate(r.next_service_due) || null; });
  return rows;
}

// A valid next_service_due on an imported row, or null to take the default.
function importServiceDue(row) {
  return row.next_service_due ? parseExpiryDate(row.next_service_due) : null;
}
const SERVICE_DUE_DEFAULT_SQL = "(CURRENT_DATE + INTERVAL '3 months')::date";
// Months between maintenance visits for a client (EEST-015): its SLA's
// interval while the SLA runs (no end date, or not yet past it), else 3.
const slaMonthsSql = clientExpr => `COALESCE((SELECT CASE WHEN c.maintenance_sla AND (c.sla_end IS NULL OR c.sla_end >= CURRENT_DATE) THEN c.sla_interval_months END FROM clients c WHERE c.id = ${clientExpr}), 3)`;
const serviceDueDefaultSql = clientExpr => `(CURRENT_DATE + make_interval(months => ${slaMonthsSql(clientExpr)}))::date`;

app.put('/api/cameras/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, comments, name, zone, model, manufacturer, resolution, archiver, ip_address, mac_address, warranty, date_cleaned } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM cameras WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    
    if (req.user.role === 'admin') {
      const query = userClientId ? 
        `UPDATE cameras SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),model=COALESCE($4,model),manufacturer=COALESCE($5,manufacturer),resolution=COALESCE($6,resolution),archiver=COALESCE($7,archiver),ip_address=COALESCE($8,ip_address),mac_address=COALESCE($9,mac_address),warranty=$10,date_cleaned=$11,comments=COALESCE($12,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$13 AND client_id=$14` :
        `UPDATE cameras SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),model=COALESCE($4,model),manufacturer=COALESCE($5,manufacturer),resolution=COALESCE($6,resolution),archiver=COALESCE($7,archiver),ip_address=COALESCE($8,ip_address),mac_address=COALESCE($9,mac_address),warranty=$10,date_cleaned=$11,comments=COALESCE($12,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$13`;
      const params = userClientId ? [name,zone,status,model,manufacturer,resolution,archiver,ip_address,formatMac(mac_address),warranty,date_cleaned,comments,id,userClientId] : [name,zone,status,model,manufacturer,resolution,archiver,ip_address,formatMac(mac_address),warranty,date_cleaned,comments,id];
      await pool.query(query, params);
    } else {
      const query = userClientId ? 'UPDATE cameras SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND client_id=$4': 'UPDATE cameras SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3';
      const params = userClientId ? [status,comments,id,userClientId] : [status,comments,id];
      await pool.query(query, params);
    }
    await saveNextServiceDue(req, 'cameras', id, userClientId);
    // Camera login: E-Tech staff (admins, technicians) only, and only the fields
    // actually sent. Client bodies never carry it (blockAssetEdit drops it).
    if (isCamsStaff(req)) await saveCameraLogin(id, req.body);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Camera ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

async function saveCameraLogin(id, body) {
  const has = k => Object.prototype.hasOwnProperty.call(body || {}, k);
  if (!has('login_username') && !has('login_password')) return false;
  await pool.query('UPDATE cameras SET login_username=COALESCE($1,login_username),login_password=COALESCE($2,login_password) WHERE id=$3',
    [has('login_username') ? String(body.login_username ?? '').slice(0, 200) : null, has('login_password') ? String(body.login_password ?? '').slice(0, 200) : null, id]);
  return true;
}

app.put('/api/cameras/:id/comment', authMiddleware, blockAssetEdit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { comments } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM cameras WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    const query = userClientId ? 'UPDATE cameras SET comments=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND client_id=$3' : 'UPDATE cameras SET comments=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2';
    const params = userClientId ? [comments,id,userClientId] : [comments,id];
    await pool.query(query, params);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Camera ${assetName} comment updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/cameras/export', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM cameras WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM cameras ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withCameraLogin(withServiceDue(result.rows)));
  } catch (err) { res.json([]); }
});

app.post('/api/import/cameras', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const cameras = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(cameras, res);
    if (!clientIds) return;
    for (const [idx, cam] of cameras.entries()) {
      await pool.query(`INSERT INTO cameras (client_id,name,zone,status,comments,model,manufacturer,resolution,archiver,ip_address,mac_address,warranty,date_cleaned,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,COALESCE($14::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx],cam.name||'',cam.zone||'',cam.status||'Working',cam.comments||'',cam.model||'',cam.manufacturer||'',cam.resolution||'',cam.archiver||'',cam.ip_address||'',formatMac(cam.mac_address)||'',cam.warranty||null,cam.date_cleaned||null,importServiceDue(cam)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(cameras);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' camera' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/doors', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const doors = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(doors, res);
    if (!clientIds) return;
    for (const [idx, door] of doors.entries()) {
      await pool.query(`INSERT INTO doors (client_id,name,zone,status,tech,reader,lock_type,ip_address,controller_type,door_swing,access_type,anti_passback,install_date,controller_warranty_expiry,reader_warranty_expiry,lock_warranty_expiry,comments,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,COALESCE($18::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx], door.name||'', door.zone||door.site||'', door.status||'Online', door.tech||'', door.reader||'', door.lock_type||'', door.ip_address||'', door.controller_type||'', door.door_swing||'', door.access_type||'', door.anti_passback||'', door.install_date||null,
          // An old-style warranty_expiry column fills any part not given.
          door.controller_warranty_expiry||door.warranty_expiry||null, door.reader_warranty_expiry||door.warranty_expiry||null, door.lock_warranty_expiry||door.warranty_expiry||null, door.comments||'',importServiceDue(door)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(doors);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' door' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/servers', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const servers = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(servers, res);
    if (!clientIds) return;
    for (const [idx, srv] of servers.entries()) {
      await pool.query(`INSERT INTO servers (client_id,name,zone,status,make,model,capacity,used,health,apps,serial,warranty_expiry,comments,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,COALESCE($14::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx],srv.name||srv.serial||'',srv.zone||srv.location||'',srv.status||'Online',srv.make||'',srv.model||'',srv.capacity||'',srv.used||'',srv.health||'',srv.apps||'',srv.serial||'',srv.warranty_expiry||null,srv.comments||'',importServiceDue(srv)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(servers);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' server' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/switches', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const switches = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(switches, res);
    if (!clientIds) return;
    for (const [idx, sw] of switches.entries()) {
      await pool.query(`INSERT INTO switches (client_id,name,zone,status,model,firmware,ip_address,mac_address,warranty_expiry,comments,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,COALESCE($11::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx],sw.name||'',sw.zone||sw.location||'',sw.status||'Online',sw.model||'',sw.firmware||'',sw.ip_address||'',formatMac(sw.mac)||'',sw.warranty_expiry||null,sw.comments||'',importServiceDue(sw)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(switches);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' switch' + (imported === 1 ? '' : 'es') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/software', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const software = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(software, res);
    if (!clientIds) return;
    for (const [idx, sw] of software.entries()) {
      await pool.query(`INSERT INTO software (client_id, name, vendor, version, license_type, status, expiry_date, warranty_expiry, comments, zone) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
        [clientIds[idx], sw.name||'', sw.vendor||'', sw.version||'', sw.license_type||'', sw.status||'Good', sw.msa_start||sw.expiry_date||null, sw.msa_expires||sw.warranty_expiry||null, sw.comments||'', String(sw.zone||'').trim().slice(0, 100)||null]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(software);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' software' + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/stations', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const stations = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(stations, res);
    if (!clientIds) return;
    for (const [idx, s] of stations.entries()) {
      await pool.query(`INSERT INTO stations (client_id,name,zone,status,make,model,apps,ip_address,install_date,warranty_expiry,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,COALESCE($11::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx], s.name||'', s.zone||'', s.status||'Online', s.make||'', s.model||'', s.apps||'', s.ip_address||'', s.install_date||null, s.warranty_expiry||null,importServiceDue(s)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(stations);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' station' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/monitors', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const monitors = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(monitors, res);
    if (!clientIds) return;
    for (const [idx, m] of monitors.entries()) {
      await pool.query(`INSERT INTO monitors (client_id,name,zone,status,make,model,size,install_date,warranty_expiry,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx], m.name||'', m.zone||'', m.status||'Online', m.make||'', m.model||'', m.size||'', m.install_date||null, m.warranty_expiry||null,importServiceDue(m)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(monitors);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' monitor' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

// R1: Other equipment (UPS, intercoms, patch panels, racks and anything else
// with no asset type of its own). No status or service due: the columns are
// name, type, make, model, serial, IP, MAC, warranty expiry and comments.
app.post('/api/import/other_equipment', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const items = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(items, res);
    if (!clientIds) return;
    for (const [idx, e] of items.entries()) {
      await pool.query(`INSERT INTO other_equipment (client_id,name,zone,type,make,model,serial,ip_address,mac_address,warranty_expiry,comments) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
        [clientIds[idx], e.name||'', e.zone||'', e.type||'', e.make||'', e.model||'', e.serial||'', e.ip_address||'', formatMac(e.mac_address||e.mac||''), parseExpiryDate(e.warranty_expiry)||null, e.comments||'']);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(items);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' item' + (imported === 1 ? '' : 's') + ' of other equipment' + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/intrusion', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const points = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(points, res);
    if (!clientIds) return;
    for (const [idx, i] of points.entries()) {
      await pool.query(`INSERT INTO intrusion (client_id,name,zone,status,module,sensor_type,ip_address,warranty_expiry,comments,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,COALESCE($10::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx], i.name||'', i.zone||'', i.status||'Online', i.module||'', i.sensor_type||'', i.ip_address||'', i.warranty_expiry||null, i.comments||'',importServiceDue(i)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(points);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' intrusion point' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

app.post('/api/import/storage', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const devices = req.body;
  let imported = 0;
  try {
    const clientIds = await validateImportClients(devices, res);
    if (!clientIds) return;
    for (const [idx, s] of devices.entries()) {
      await pool.query(`INSERT INTO storage (client_id,name,zone,status,type,make,model,capacity,used,serial,warranty_expiry,comments,next_service_due) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,COALESCE($13::date, ${serviceDueDefaultSql('$1')}))`,
        [clientIds[idx], s.name||'', s.zone||'', s.status||'Online', s.type||'', s.make||'', s.model||'', s.capacity||'', s.used||'', s.serial||'', s.warranty_expiry||null, s.comments||'',importServiceDue(s)]);
      imported++;
    }
    const { clientIdForLog, clientLabel } = await describeClientsForLog(devices);
    await logActivity(clientIdForLog, req.user.username, 'Import', 'Imported ' + imported + ' storage device' + (imported === 1 ? '' : 's') + clientLabel);
    res.json({ success: true, imported });
  } catch (err) { res.status(500).json({ error: err.message, imported }); }
});

// ============================================================
// DOORS
// ============================================================

app.get('/api/doors', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM doors WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM doors ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/doors/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, comments, name, zone, tech, reader, lock_type, ip_address, controller_type, door_swing, access_type, anti_passback, install_date, controller_warranty_expiry, reader_warranty_expiry, lock_warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM doors WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    if (req.user.role === 'admin') {
      const query = userClientId ? `UPDATE doors SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),tech=COALESCE($4,tech),reader=COALESCE($5,reader),lock_type=COALESCE($6,lock_type),ip_address=COALESCE($7,ip_address),controller_type=COALESCE($8,controller_type),door_swing=COALESCE($9,door_swing),access_type=COALESCE($10,access_type),anti_passback=COALESCE($11,anti_passback),install_date=$12,controller_warranty_expiry=$13,reader_warranty_expiry=$14,lock_warranty_expiry=$15,comments=COALESCE($16,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$17 AND client_id=$18` : `UPDATE doors SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),tech=COALESCE($4,tech),reader=COALESCE($5,reader),lock_type=COALESCE($6,lock_type),ip_address=COALESCE($7,ip_address),controller_type=COALESCE($8,controller_type),door_swing=COALESCE($9,door_swing),access_type=COALESCE($10,access_type),anti_passback=COALESCE($11,anti_passback),install_date=$12,controller_warranty_expiry=$13,reader_warranty_expiry=$14,lock_warranty_expiry=$15,comments=COALESCE($16,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$17`;
      const params = userClientId ? [name,zone,status,tech,reader,lock_type,ip_address,controller_type,door_swing,access_type,anti_passback,install_date,controller_warranty_expiry,reader_warranty_expiry,lock_warranty_expiry,comments,id,userClientId] : [name,zone,status,tech,reader,lock_type,ip_address,controller_type,door_swing,access_type,anti_passback,install_date,controller_warranty_expiry,reader_warranty_expiry,lock_warranty_expiry,comments,id];
      await pool.query(query, params);
    } else {
      const query = userClientId ? 'UPDATE doors SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND client_id=$4' : 'UPDATE doors SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3';
      const params = userClientId ? [status,comments,id,userClientId] : [status,comments,id];
      await pool.query(query, params);
    }
    // The door controller's MAC (staff admins), formatted like every other MAC.
    if (req.user.role === 'admin' && req.body.mac_address !== undefined) {
      await pool.query(`UPDATE doors SET mac_address=$1 WHERE id=$2${userClientId ? ' AND client_id=$3' : ''}`, [formatMac(String(req.body.mac_address ?? '')) || '', id, ...(userClientId ? [userClientId] : [])]);
    }
    await saveNextServiceDue(req, 'doors', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Door ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// SERVERS
// ============================================================

app.get('/api/servers', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM servers WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM servers ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/servers/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, comments, name, zone, make, model, capacity, used, health, apps, serial, warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM servers WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    if (req.user.role === 'admin') {
      const query = userClientId ? 
        `UPDATE servers SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),make=COALESCE($4,make),model=COALESCE($5,model),capacity=COALESCE($6,capacity),used=COALESCE($7,used),health=COALESCE($8,health),apps=COALESCE($9,apps),serial=COALESCE($10,serial),warranty_expiry=$11,comments=COALESCE($12,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$13 AND client_id=$14` :
        `UPDATE servers SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),make=COALESCE($4,make),model=COALESCE($5,model),capacity=COALESCE($6,capacity),used=COALESCE($7,used),health=COALESCE($8,health),apps=COALESCE($9,apps),serial=COALESCE($10,serial),warranty_expiry=$11,comments=COALESCE($12,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$13`;
      const params = userClientId ? 
        [name,zone,status,make,model,capacity,used,health,apps,serial,warranty_expiry,comments,id,userClientId] : 
        [name,zone,status,make,model,capacity,used,health,apps,serial,warranty_expiry,comments,id];
      await pool.query(query, params);
    } else {
      const query = userClientId ? 'UPDATE servers SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND client_id=$4' : 'UPDATE servers SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3';
      const params = userClientId ? [status,comments,id,userClientId] : [status,comments,id];
      await pool.query(query, params);
    }
    await saveNextServiceDue(req, 'servers', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Server ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// STORAGE
// ============================================================

app.get('/api/storage', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM storage WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM storage ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/storage/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, comments, name, zone, type, make, model, capacity, used, serial, warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM storage WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    if (req.user.role === 'admin') {
      const query = userClientId ?
        `UPDATE storage SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),type=COALESCE($4,type),make=COALESCE($5,make),model=COALESCE($6,model),capacity=COALESCE($7,capacity),used=COALESCE($8,used),serial=COALESCE($9,serial),warranty_expiry=$10,comments=COALESCE($11,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$12 AND client_id=$13` :
        `UPDATE storage SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),type=COALESCE($4,type),make=COALESCE($5,make),model=COALESCE($6,model),capacity=COALESCE($7,capacity),used=COALESCE($8,used),serial=COALESCE($9,serial),warranty_expiry=$10,comments=COALESCE($11,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$12`;
      const params = userClientId ?
        [name,zone,status,type,make,model,capacity,used,serial,warranty_expiry,comments,id,userClientId] :
        [name,zone,status,type,make,model,capacity,used,serial,warranty_expiry,comments,id];
      await pool.query(query, params);
    } else {
      const query = userClientId ? 'UPDATE storage SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND client_id=$4' : 'UPDATE storage SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3';
      const params = userClientId ? [status,comments,id,userClientId] : [status,comments,id];
      await pool.query(query, params);
    }
    await saveNextServiceDue(req, 'storage', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Storage device ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// SWITCHES
// ============================================================

app.get('/api/switches', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM switches WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM switches ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/switches/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, comments, name, zone, model, firmware, ip_address, mac, warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM switches WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    if (req.user.role === 'admin') {
      const query = userClientId ? `UPDATE switches SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),model=COALESCE($4,model),firmware=COALESCE($5,firmware),ip_address=COALESCE($6,ip_address),mac_address=COALESCE($7,mac_address),warranty_expiry=$8,comments=COALESCE($9,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$10 AND client_id=$11` : `UPDATE switches SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),model=COALESCE($4,model),firmware=COALESCE($5,firmware),ip_address=COALESCE($6,ip_address),mac_address=COALESCE($7,mac_address),warranty_expiry=$8,comments=COALESCE($9,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$10`;
      const params = userClientId ? [name,zone,status,model,firmware,ip_address,formatMac(mac),warranty_expiry,comments,id,userClientId] : [name,zone,status,model,firmware,ip_address,formatMac(mac),warranty_expiry,comments,id];
      await pool.query(query, params);
    } else {
      const query = userClientId ? 'UPDATE switches SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND client_id=$4' : 'UPDATE switches SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3';
      const params = userClientId ? [status,comments,id,userClientId] : [status,comments,id];
      await pool.query(query, params);
    }
    await saveNextServiceDue(req, 'switches', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Switch ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// SOFTWARE
// ============================================================

app.get('/api/software', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM software WHERE client_id=$1 ORDER BY name' : 'SELECT * FROM software ORDER BY name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(filterSoftwareAccess(result.rows, req));
  } catch (err) { res.json([]); }
});

// Software is edited like any other asset: E-Tech staff change every field, client accounts their
// comments only (blockAssetEdit checks the client), as for Other equipment.
app.put('/api/software/:id', authMiddleware, blockAssetEdit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { name, vendor, version, license_type, status, expiry_date, warranty_expiry, comments, zone } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = (await pool.query('SELECT name, client_id FROM software WHERE id=$1', [id])).rows[0];
    if (!asset) return res.status(404).json({ error: 'Not found' });
    const assetClient = await getClientNameById(asset.client_id);
    if (isClientAccount(req)) {
      await pool.query('UPDATE software SET comments=COALESCE($1,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND client_id=$3', [comments, id, req.user.client_id]);
      await logActivity(asset.client_id || req.user.client_id, req.user.username, 'Updated', `Software ${asset.name || id} comments updated (${assetClient})`);
      return res.json({ success: true });
    }
    if (name !== undefined && !String(name).trim()) return res.status(400).json({ error: 'Name is required' });
    const day = (v) => (v ? String(v).slice(0, 10) : null);
    // The MSA dates change only when sent (an empty value clears one), so a comments-only save keeps them.
    // FEAT-012: zone (the site) changes only when sent; an empty value means no site.
    const params = [name, vendor, version, license_type, status, day(expiry_date), day(warranty_expiry), comments, id, expiry_date !== undefined, warranty_expiry !== undefined,
      zone !== undefined, zone === undefined ? null : (String(zone || '').trim().slice(0, 100) || null)];
    if (userClientId) params.push(userClientId);
    await pool.query(
      `UPDATE software SET name=COALESCE($1,name),vendor=COALESCE($2,vendor),version=COALESCE($3,version),license_type=COALESCE($4,license_type),status=COALESCE($5,status),
        expiry_date=CASE WHEN $10::boolean THEN $6 ELSE expiry_date END,warranty_expiry=CASE WHEN $11::boolean THEN $7 ELSE warranty_expiry END,comments=COALESCE($8,comments),
        zone=CASE WHEN $12::boolean THEN $13 ELSE zone END,updated_at=CURRENT_TIMESTAMP
       WHERE id=$9${userClientId ? ' AND client_id=$14' : ''}`, params);
    await logActivity(asset.client_id || userClientId || 1, req.user.username, 'Updated', `Software ${asset.name || id} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// INTRUSION
// ============================================================

app.get('/api/intrusion', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM intrusion WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM intrusion ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/intrusion/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, comments, name, zone, module, sensor_type, ip_address, warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM intrusion WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    let query, params;
    if (req.user.role === 'admin') {
      query = userClientId ?
        'UPDATE intrusion SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),module=COALESCE($4,module),sensor_type=COALESCE($5,sensor_type),ip_address=COALESCE($6,ip_address),warranty_expiry=$7,comments=COALESCE($8,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$9 AND client_id=$10' :
        'UPDATE intrusion SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),module=COALESCE($4,module),sensor_type=COALESCE($5,sensor_type),ip_address=COALESCE($6,ip_address),warranty_expiry=$7,comments=COALESCE($8,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$9';
      params = userClientId ?
        [name,zone,status,module,sensor_type,ip_address,warranty_expiry,comments,id,userClientId] :
        [name,zone,status,module,sensor_type,ip_address,warranty_expiry,comments,id];
    } else {
      query = userClientId ? 'UPDATE intrusion SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3 AND client_id=$4' : 'UPDATE intrusion SET status=COALESCE($1,status),comments=COALESCE($2,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$3';
      params = userClientId ? [status,comments,id,userClientId] : [status,comments,id];
    }
    await pool.query(query, params);
    await saveNextServiceDue(req, 'intrusion', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Intrusion point ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// CSV EXPORTS
// ============================================================
// Built here rather than in the browser (antivirus flagged the old Blob
// downloads). The dashboard calls .../link with its Authorization header and
// gets back a one-time URL (60 s, single use) holding the finished file, then
// navigates to it so the browser does a normal download. Calling the export
// URL itself with an Authorization header returns the CSV directly. Rows are
// scoped exactly like the matching list route; staff may add ?client_id=.
const EXPORT_TYPES = {
  cameras: { table: 'cameras', order: 'zone, name', zoned: true, columns: ['name','zone','status','comments','model','manufacturer','resolution','archiver','ip_address','mac_address','warranty','date_cleaned','next_service_due'] },
  doors: { table: 'doors', order: 'zone,name', zoned: true, columns: ['name','zone','status','tech','reader','lock_type','door_swing','access_type','anti_passback','controller_type','ip_address','mac_address','install_date','controller_warranty_expiry','reader_warranty_expiry','lock_warranty_expiry','comments','next_service_due'] },
  servers: { table: 'servers', order: 'zone,name', zoned: true, columns: ['name','zone','status','make','model','capacity','used','health','apps','serial','warranty_expiry','comments','next_service_due'] },
  switches: { table: 'switches', order: 'zone,name', zoned: true, columns: ['name','zone','status','model','firmware','ip_address','mac','warranty_expiry','comments','next_service_due'],
    // The CSV header stays 'mac' (what the importer reads); the column is mac_address.
    source: { mac: 'mac_address' } },
  storage: { table: 'storage', order: 'zone,name', zoned: true, columns: ['name','zone','status','type','make','model','capacity','used','serial','warranty_expiry','comments','next_service_due'] },
  intrusion: { table: 'intrusion', order: 'zone,name', zoned: true, columns: ['name','zone','status','module','sensor_type','ip_address','warranty_expiry','comments','next_service_due'] },
  stations: { table: 'stations', order: 'zone,name', zoned: true, columns: ['name','zone','status','make','model','apps','ip_address','install_date','warranty_expiry','next_service_due'] },
  monitors: { table: 'monitors', order: 'zone,name', zoned: true, columns: ['name','zone','status','make','model','size','install_date','warranty_expiry','next_service_due'] },
  other_equipment: { table: 'other_equipment', order: 'zone,name', zoned: true, file: 'other-equipment', columns: ['name','zone','type','make','model','serial','ip_address','mac_address','warranty_expiry','comments'] },
  software: { table: 'software', order: 'zone,name', zoned: 'software', columns: ['name','zone','vendor','version','license_type','status','msa_start','msa_expires','comments'],
    // Shown as MSA Start / MSA Expires; the columns are still expiry_date / warranty_expiry.
    source: { msa_start: 'expiry_date', msa_expires: 'warranty_expiry' } },
  servicerequests: { table: 'service_requests', order: 'created_at DESC', zoned: false, file: 'service-requests', where: 'NOT is_demo', columns: ['sr_id','client','site','subject','category','priority','assigned_to','status','notes','received'] },
};
const EXPORT_LINK_TTL_MS = 60 * 1000;
// INT-22: what each export is, in its file name.
const EXPORT_LABELS = { cameras: 'Cameras', doors: 'Doors', servers: 'Servers', switches: 'Switches', storage: 'Storage', intrusion: 'Intrusion', stations: 'Stations', monitors: 'Monitors', other_equipment: 'Other equipment', software: 'Software', servicerequests: 'Service requests' };

// INT-22 (the same rule as Operations Center's lib/fileNames.ts): every download is named
//   <Client code> - <What it is> - <Project or site, when it's about one> - <YYYY-MM-DD>.<ext>
// "E-Tech" when no client is involved, "(Demo)" after the code for demo data, "(filtered)" for
// filtered exports. Characters not allowed in file names are removed; kept under ~150 characters.
function cleanNamePart(s) {
  return String(s ?? '').replace(/[\\/:*?"<>|\u0000-\u001f\u007f]+/g, ' ').replace(/\s+/g, ' ').trim().replace(/[. ]+$/, '');
}
function jamaicaDay(d = new Date()) { return d.toLocaleDateString('en-CA', { timeZone: 'America/Jamaica' }); }
function buildFileName({ client, demo, what, subject, filtered, date, ext }) {
  const room = 150 - String(ext).length - 1;
  const who = cleanNamePart(client) ? cleanNamePart(client) + (demo ? ' (Demo)' : '') : 'E-Tech';
  let w = cleanNamePart(what) || 'Export', sub = cleanNamePart(subject);
  if (filtered) { if (sub) sub += ' (filtered)'; else w += ' (filtered)'; }
  const day = date === null ? '' : cleanNamePart(date === undefined ? jamaicaDay() : date);
  const base = [who, w, sub, day].filter(Boolean).join(' - ');
  return base.slice(0, room).trim() + '.' + ext;
}
// Both forms, so names with accents survive (RFC 6266).
function contentDisposition(filename, inline = false) {
  const ascii = String(filename).replace(/[^\x20-\x7e]/g, '-').replace(/["\\]/g, '');
  return `${inline ? 'inline' : 'attachment'}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}
const exportLinks = new Map(); // token -> { type, template, filename, csv, expires }
const EXPORT_DATE_COLUMNS = new Set(['warranty', 'warranty_expiry', 'controller_warranty_expiry', 'reader_warranty_expiry', 'lock_warranty_expiry', 'install_date', 'expiry_date', 'msa_start', 'msa_expires', 'date_cleaned', 'received', 'next_service_due']);
const exportJamaicaDate = new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Jamaica', year: 'numeric', month: '2-digit', day: '2-digit' });

// Dates go out as YYYY-MM-DD. pg reads a DATE column as local midnight, so a
// midnight value is that calendar day whatever the server's time zone; any
// other moment is the Jamaica day it falls on. Text that isn't a readable
// date is written unchanged.
function exportDate(v) {
  if (v === null || v === undefined || v === '') return '';
  if (v instanceof Date) {
    if (isNaN(v)) return '';
    if (!v.getHours() && !v.getMinutes() && !v.getSeconds() && !v.getMilliseconds()) {
      return v.getFullYear() + '-' + String(v.getMonth() + 1).padStart(2, '0') + '-' + String(v.getDate()).padStart(2, '0');
    }
    return exportJamaicaDate.format(v);
  }
  return parseExpiryDate(v) || String(v);
}

// A cell starting with = + - @ tab or CR gets a leading apostrophe so
// spreadsheets don't run it as a formula; the dashboard importer strips it.
function csvCell(v) {
  if (v === null || v === undefined) v = '';
  v = String(v);
  if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
  if (/[",\n\r]/.test(v)) return '"' + v.replace(/"/g, '""') + '"';
  return v;
}
function csvFile(rows) {
  return '﻿' + rows.map(r => r.map(csvCell).join(',')).join('\r\n');
}

async function buildExport(req, type, template) {
  const def = EXPORT_TYPES[type];
  const what = EXPORT_LABELS[type] || type;
  if (template) return { filename: buildFileName({ what: what + ' import template', date: null, ext: 'csv' }), csv: csvFile([def.columns]), rows: 0 };
  let clientId = req.user.role === 'admin' ? null : req.user.client_id;
  if (!clientId && !isClientAccount(req) && /^\d+$/.test(String(req.query.client_id || ''))) clientId = Number(req.query.client_id);
  const conds = [clientId && 'client_id=$1', def.where].filter(Boolean);
  const result = await pool.query(
    `SELECT * FROM ${def.table}${conds.length ? ' WHERE ' + conds.join(' AND ') : ''} ORDER BY ${def.order}`,
    clientId ? [clientId] : []
  );
  const rows = def.zoned === 'software' ? filterSoftwareAccess(result.rows, req) : def.zoned ? filterByZoneAccess(result.rows, req) : result.rows;
  // INT-12: the zone column is shown as "site" (the importer reads either).
  const out = [def.columns.map(c => (c === 'zone' ? 'site' : c))].concat(rows.map(r => def.columns.map(c => {
    const v = r[(def.source && def.source[c]) || c];
    if (EXPORT_DATE_COLUMNS.has(c)) return exportDate(v);
    return v !== null && typeof v === 'object' ? JSON.stringify(v) : v ?? '';
  })));
  // The client's code (its CAMS name, INT-9); all clients: "E-Tech".
  const client = clientId ? await getClientNameById(clientId) : null;
  return { filename: buildFileName({ client, what, ext: 'csv' }), csv: csvFile(out), rows: rows.length };
}

function sendCsv(res, filename, csv) {
  res.set('Content-Type', 'text/csv; charset=utf-8');
  res.set('Content-Disposition', contentDisposition(filename));
  res.set('Cache-Control', 'no-store');
  res.send(csv);
}

function exportRoutes(template) {
  const path = '/api/export/:type' + (template ? '/template' : '');
  app.get(path + '/link', authMiddleware, async (req, res) => {
    if (!EXPORT_TYPES[req.params.type]) return res.status(404).json({ error: 'Unknown export type' });
    if (!dbConnected && !template) return res.status(503).json({ error: 'DB not connected' });
    try {
      const built = await buildExport(req, req.params.type, template);
      const now = Date.now();
      for (const [t, l] of exportLinks) if (l.expires <= now) exportLinks.delete(t);
      const token = crypto.randomBytes(24).toString('hex');
      exportLinks.set(token, { type: req.params.type, template, filename: built.filename, csv: built.csv, expires: now + EXPORT_LINK_TTL_MS });
      // FEAT-014: a client account's exports.
      if (!template && isClientAccount(req)) await logActivity(req.user.client_id, req.user.email, 'Download', `Exported ${built.rows} row${built.rows === 1 ? '' : 's'} as CSV (${built.filename})`);
      res.json({ url: path.replace(':type', req.params.type) + '?dl=' + token, rows: built.rows, filename: built.filename });
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
  app.get(path, async (req, res, next) => {
    if (!EXPORT_TYPES[req.params.type]) return res.status(404).json({ error: 'Unknown export type' });
    if (req.query.dl === undefined) return next();
    const token = String(req.query.dl);
    const link = exportLinks.get(token);
    exportLinks.delete(token);
    if (!link || link.expires <= Date.now() || link.type !== req.params.type || link.template !== template) {
      return res.status(410).type('text/plain').send('This download link has expired or was already used. Export again from CAMS.');
    }
    sendCsv(res, link.filename, link.csv);
  }, authMiddleware, async (req, res) => {
    if (!dbConnected && !template) return res.status(503).json({ error: 'DB not connected' });
    try {
      const built = await buildExport(req, req.params.type, template);
      sendCsv(res, built.filename, built.csv);
    } catch (err) { res.status(500).json({ error: err.message }); }
  });
}
exportRoutes(false);
exportRoutes(true);

// ============================================================
// FIELD APP DEVICE UPDATES
// ============================================================
// Comments only. The full PUT /api/<type>/:id routes write every date
// column exactly as sent (so the dashboard's edit forms can clear them),
// which meant a comment-only PUT from the field app set warranty/purchase/
// install dates to NULL; this route touches nothing but `comments` (and, for
// cameras, the camera login). Device status is changed on the dashboard only,
// so a body with `status` is refused outright. Used only by the field app.
// E-Tech staff only (admin, technician).
const PATCHABLE_ASSETS = {
  cameras: { label: 'Camera', comments: true },
  doors: { label: 'Door', comments: true },
  servers: { label: 'Server', comments: true },
  storage: { label: 'Storage device', comments: true },
  switches: { label: 'Switch', comments: true },
  intrusion: { label: 'Intrusion point', comments: true },
  // stations and monitors have no comments column, so nothing to update
  stations: { label: 'Station', comments: false },
  monitors: { label: 'Monitor', comments: false },
};

app.patch('/api/assets/:type/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin' && req.user.role !== 'technician') return res.status(403).json({ error: 'Not authorized' });
  const { type, id } = req.params;
  const spec = Object.prototype.hasOwnProperty.call(PATCHABLE_ASSETS, type) ? PATCHABLE_ASSETS[type] : null;
  if (!spec) return res.status(400).json({ error: 'type must be one of: ' + Object.keys(PATCHABLE_ASSETS).join(', ') });

  const body = req.body && typeof req.body === 'object' ? req.body : {};
  if (Object.prototype.hasOwnProperty.call(body, 'status')) return res.status(400).json({ error: "Device status can't be changed from the field app." });
  const has = k => Object.prototype.hasOwnProperty.call(body, k);
  const sendsLogin = type === 'cameras' && (has('login_username') || has('login_password'));
  if (!sendsLogin) {
    if (!spec.comments) return res.status(400).json({ error: `${spec.label}s don't have comments` });
    if (!has('comments')) return res.status(400).json({ error: 'Send comments' });
  }
  const comments = body.comments;
  if (has('comments') && comments !== null && typeof comments !== 'string') return res.status(400).json({ error: 'comments must be a string' });
  for (const k of ['login_username', 'login_password']) if (sendsLogin && has(k) && body[k] !== null && typeof body[k] !== 'string') return res.status(400).json({ error: `${k} must be a string` });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (!/^\d+$/.test(id) || Number(id) > 2147483647) return res.status(404).json({ error: 'Device not found' });

  try {
    const result = has('comments')
      ? await pool.query(`UPDATE ${type} SET comments = $1, updated_at = CURRENT_TIMESTAMP WHERE id = $2 RETURNING *`, [comments, Number(id)])
      : await pool.query(`UPDATE ${type} SET updated_at = CURRENT_TIMESTAMP WHERE id = $1 RETURNING *`, [Number(id)]);
    let asset = result.rows[0];
    if (!asset) return res.status(404).json({ error: 'Device not found' });
    if (sendsLogin) {
      await saveCameraLogin(asset.id, body);
      asset = (await pool.query('SELECT * FROM cameras WHERE id = $1', [asset.id])).rows[0];
    }
    if (type === 'cameras') withCameraLogin([asset], req);
    const assetClient = await getClientNameById(asset.client_id);
    const what = [has('comments') && 'comment', sendsLogin && 'login'].filter(Boolean).join(' and ');
    await logActivity(asset.client_id || 1, req.user.username, 'Updated', `${spec.label} ${asset.name || id} ${what} updated (${assetClient})`);
    res.json({ success: true, data: asset });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// EEST LINK (INT-0, INT-1)
// ============================================================
// The two servers trust each other through one shared key, sent as
// X-Integration-Key (EEST_INTEGRATION_KEY, or CAMS_INTEGRATION_KEY), compared
// in constant time; 503 while it isn't set. EEST calls the routes under
// /api/integrations/eest/ with it (never a CAMS login). Every action taken
// for EEST is in the activity log as "<who> (via EEST)".
//
// One client list: EEST owns the client record (name, sites). Each CAMS
// client stores its EEST client id (clients.eest_client_id) and each zone its
// EEST site id (zones.eest_site_id). A client or zone created in CAMS is sent
// to EEST, linked; one EEST already has under that name waits for an admin to
// match it in EEST (nothing links by name on its own).
//
// Calls to EEST go through eest_outbox: queued, sent within a minute, retried
// with backoff, and shown with any error on Files & Logs (admins). A user's
// save never waits for EEST.

function eestKey() { return process.env.EEST_INTEGRATION_KEY || process.env.CAMS_INTEGRATION_KEY || ''; }
function eestBase() { return String(process.env.EEST_URL || process.env.EEST_API_URL || '').trim().replace(/\/+$/, '').replace(/\/api$/, ''); }
const sha256Buf = s => crypto.createHash('sha256').update(String(s)).digest();

// Checks X-Integration-Key; sends the error and returns false when it's
// missing or wrong. Hashing both sides first keeps the compare constant-time
// whatever the lengths.
function checkEestKey(req, res) {
  const key = eestKey();
  if (!key) { res.status(503).json({ error: "The Operations Center integration isn't configured" }); return false; }
  if (!crypto.timingSafeEqual(sha256Buf(req.get('x-integration-key') || ''), sha256Buf(key))) { res.status(401).json({ error: 'Invalid integration key' }); return false; }
  return true;
}
// Who did it in EEST (X-Acting-User, URI-encoded), for the activity log.
function eestActor(req) {
  let who = '';
  try { who = decodeURIComponent(req.get('x-acting-user') || ''); } catch (e) { who = ''; }
  who = who.replace(/[\r\n]/g, ' ').trim().slice(0, 80);
  return (who || 'Operations Center') + ' (via Operations Center)';
}
// EEST acts as a CAMS admin on these routes only.
function eestIntegrationUser(req) { return { username: eestActor(req), role: 'admin', via: 'EEST' }; }
// INT-8: client portal users are managed from EEST (the Operations Center),
// through the same admin routes, logged as "<admin> (via Operations Center)".
const EEST_USER_ROUTE = /^\/(users|invites|my-team)(\/|$)/;
function opsCenterUser(req) {
  let who = '';
  try { who = decodeURIComponent(req.get('x-acting-user') || ''); } catch (e) { who = ''; }
  who = who.replace(/[\r\n]/g, ' ').trim().slice(0, 80);
  return { username: (who || 'Operations Center') + ' (via Operations Center)', role: 'admin', via: 'EEST' };
}
function eestAuth(req, res, next) {
  if (!checkEestKey(req, res)) return;
  req.eestIntegration = eestIntegrationUser(req);
  req.user = req.eestIntegration;
  next();
}

// Existing CAMS routes EEST may use with the key, reached as
// /api/integrations/eest/<path>: the request is checked here, then handed on
// to the normal /api/<path> route (authMiddleware lets it through as EEST).
const EEST_PASSTHROUGH = [
  ['GET', /^\/service-requests$/],
  ['PUT', /^\/service-requests\/\d+$/],
  ['GET', /^\/zones$/],
  ['GET', /^\/zones\/discover$/],
  ['POST', /^\/import\/(cameras|doors|servers|switches|software|stations|monitors|intrusion|storage)$/],
  // INT-8: client portal users and invites (same checks, emails and log entries as the admin routes).
  ['GET', /^\/users$/],
  ['POST', /^\/users\/invite$/],
  ['PUT', /^\/users\/\d+\/status$/],
  ['DELETE', /^\/users\/\d+$/],
  ['POST', /^\/users\/\d+\/send-password-reset$/],
  ['POST', /^\/users\/\d+\/reset-onboarding$/],
  // FEAT-013: Operations Center's "Reset two-factor".
  ['POST', /^\/users\/\d+\/reset-2fa$/],
  ['PUT', /^\/my-team\/\d+\/zones$/],
  ['PUT', /^\/my-team\/\d+\/name$/],
  ['DELETE', /^\/invites\/\d+$/],
  ['POST', /^\/invites\/\d+\/resend$/],
];
function eestPassthrough(req, res, next) {
  if (!req.path.startsWith('/api/integrations/eest/')) return next();
  const sub = req.path.slice('/api/integrations/eest'.length);
  if (!EEST_PASSTHROUGH.some(([m, re]) => m === req.method && re.test(sub))) return next();
  if (!checkEestKey(req, res)) return;
  req.eestIntegration = EEST_USER_ROUTE.test(sub) ? opsCenterUser(req) : eestIntegrationUser(req);
  req.url = '/api' + req.url.slice('/api/integrations/eest'.length);
  next();
}

// ---- Clients ----
app.get('/api/integrations/eest/clients', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const rows = (await pool.query('SELECT id, name, full_name, eest_client_id FROM clients ORDER BY LOWER(name)')).rows;
    // INT-9: the names each client had before it was renamed (from the activity log's "Client A
    // renamed to B" lines), oldest first, so Operations Center can recover a client's code.
    const renames = (await pool.query("SELECT detail FROM activity_log WHERE detail LIKE 'Client % renamed to %' ORDER BY created_at, id")).rows
      .map(r => /^Client (.+) renamed to (.+)$/.exec(r.detail)).filter(Boolean).map(m => ({ from: m[1], to: m[2] }));
    const formerNames = name => {
      const out = [];
      let cur = name;
      for (let i = renames.length - 1; i >= 0 && out.length < 20; i--) if (renames[i].to === cur && !out.includes(renames[i].from) && renames[i].from !== name) { out.unshift(renames[i].from); cur = renames[i].from; }
      return out;
    };
    res.json(rows.map(r => ({ id: r.id, name: r.name, full_name: r.full_name || null, eest_client_id: r.eest_client_id || null, former_names: formerNames(r.name) })));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// INT-7: a client's logo set, for EEST when it links a client.
app.get('/api/integrations/eest/clients/:id/logos', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Bad client id' });
  try {
    const r = (await pool.query('SELECT logo_url, logo_full_url, logo_dark_url, logo_full_dark_url, logo_display, logos_updated_at FROM clients WHERE id=$1', [id])).rows[0];
    if (!r) return res.status(404).json({ error: 'Client not found' });
    res.json(clientLogosOut(r));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// The SLA fields EEST sends with a client (EEST-015): maintenance_sla,
// sla_start, sla_end (YYYY-MM-DD or null) and sla_interval_months (1-12).
// Only the fields present are changed. Read-only in CAMS.
async function saveEestSla(db, clientId, body) {
  const has = k => Object.prototype.hasOwnProperty.call(body || {}, k);
  if (!['maintenance_sla', 'sla_start', 'sla_end', 'sla_interval_months'].some(has)) return;
  const day = v => (v ? parseExpiryDate(v) : null);
  const months = Number(body.sla_interval_months);
  await db.query(`UPDATE clients SET maintenance_sla = CASE WHEN $2 THEN $3 ELSE maintenance_sla END, sla_start = CASE WHEN $4 THEN $5::date ELSE sla_start END,
    sla_end = CASE WHEN $6 THEN $7::date ELSE sla_end END, sla_interval_months = CASE WHEN $8 THEN $9 ELSE sla_interval_months END WHERE id = $1`,
    [clientId, has('maintenance_sla'), body.maintenance_sla === true, has('sla_start'), day(body.sla_start), has('sla_end'), day(body.sla_end),
     has('sla_interval_months') && Number.isInteger(months) && months >= 1 && months <= 12, Number.isInteger(months) && months >= 1 && months <= 12 ? months : 3]);
}

// POST { name, full_name?, eest_client_id, maintenance_sla?, sla_* } — a client created in EEST (name is
// its code, INT-9; full_name is shown to staff only). Returns the CAMS
// client it's linked to; 409 (needs_match) when CAMS already has a client by
// that name, for an admin to match in EEST.
app.post('/api/integrations/eest/clients', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const name = typeof req.body.name === 'string' ? req.body.name.trim().slice(0, 200) : '';
  const eestId = typeof req.body.eest_client_id === 'string' ? req.body.eest_client_id.trim() : '';
  const fullName = typeof req.body.full_name === 'string' ? req.body.full_name.trim().slice(0, 300) || null : null;
  if (!name || !eestId) return res.status(400).json({ error: 'name and eest_client_id are required' });
  try {
    const linked = (await pool.query('SELECT id, name FROM clients WHERE eest_client_id=$1', [eestId])).rows[0];
    if (linked) { if (fullName) await pool.query('UPDATE clients SET full_name=$1 WHERE id=$2', [fullName, linked.id]); await saveEestSla(pool, linked.id, req.body); await applyEestLogos(pool, linked.id, req.body.logos); return res.json({ id: linked.id, name: linked.name, eest_client_id: eestId }); }
    const same = (await pool.query('SELECT id, eest_client_id FROM clients WHERE LOWER(TRIM(name))=LOWER($1) LIMIT 1', [name])).rows[0];
    if (same) return res.status(409).json({ error: `CAMS already has a client called ${name}. Match it in Operations Center (Clients › CAMS).`, needs_match: true, cams_client_id: same.id });
    const created = (await pool.query('INSERT INTO clients (name, eest_client_id, full_name) VALUES ($1, $2, $3) RETURNING id, name', [name, eestId, fullName])).rows[0];
    await saveEestSla(pool, created.id, req.body);
    await applyEestLogos(pool, created.id, req.body.logos);
    await logActivity(created.id, req.user.username, 'Created', 'Client ' + name + ' added');
    res.json({ id: created.id, name: created.name, eest_client_id: eestId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// PUT { name?, full_name?, eest_client_id?, maintenance_sla?, sla_*? } — EEST renames the
// client (it owns the name: the client's code, INT-9), updates its full name (staff only), sets
// its SLA, or links / unlinks it
// (eest_client_id null) after an admin's match.
app.put('/api/integrations/eest/clients/:id', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Bad client id' });
  const has = k => Object.prototype.hasOwnProperty.call(req.body, k);
  const newName = has('name') ? String(req.body.name || '').trim().slice(0, 200) : undefined;
  if (newName !== undefined && !newName) return res.status(400).json({ error: 'Client name is required' });
  const eestId = has('eest_client_id') ? (req.body.eest_client_id ? String(req.body.eest_client_id).trim() : null) : undefined;
  const fullName = has('full_name') ? (String(req.body.full_name || '').trim().slice(0, 300) || null) : undefined;
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const cur = (await db.query('SELECT id, name, eest_client_id FROM clients WHERE id=$1 FOR UPDATE', [id])).rows[0];
    if (!cur) { await db.query('ROLLBACK'); return res.status(404).json({ error: 'Client not found' }); }
    const renaming = newName !== undefined && newName !== cur.name;
    if (renaming && (await db.query('SELECT 1 FROM clients WHERE LOWER(name)=LOWER($1) AND id<>$2 LIMIT 1', [newName, id])).rowCount) {
      await db.query('ROLLBACK'); return res.status(409).json({ error: 'Another CAMS client already has that name' });
    }
    if (eestId) await db.query('UPDATE clients SET eest_client_id=NULL WHERE eest_client_id=$1 AND id<>$2', [eestId, id]);
    if (renaming) {
      await db.query('UPDATE clients SET name=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2', [newName, id]);
      await db.query('UPDATE service_requests SET client=$1 WHERE client=$2', [newName, cur.name]);
    }
    if (eestId !== undefined) await db.query('UPDATE clients SET eest_client_id=$1 WHERE id=$2', [eestId, id]);
    if (fullName !== undefined) await db.query('UPDATE clients SET full_name=$1 WHERE id=$2', [fullName, id]);
    await saveEestSla(db, id, req.body);
    const logosApplied = await applyEestLogos(db, id, req.body.logos);
    await db.query('COMMIT');
    if (logosApplied) await logActivity(id, req.user.username, 'Updated', `Client ${renaming ? newName : cur.name} logos updated from Operations Center`);
    if (renaming) await logActivity(id, req.user.username, 'Updated', `Client ${cur.name} renamed to ${newName}`);
    if (eestId !== undefined && eestId !== (cur.eest_client_id || null)) await logActivity(id, req.user.username, 'Updated', `Client ${renaming ? newName : cur.name} ${eestId ? 'linked to' : 'unlinked from'} its Operations Center client`);
    // Newly linked: its logos go to EEST (EEST keeps its own if they're newer).
    if (eestId && eestId !== (cur.eest_client_id || null)) queueEest('client-logos', id);
    res.json({ id, name: renaming ? newName : cur.name, eest_client_id: eestId !== undefined ? eestId : cur.eest_client_id || null });
  } catch (err) {
    await db.query('ROLLBACK').catch(() => {});
    if (err.code === '23505') return res.status(409).json({ error: 'Another CAMS client already has that name' });
    res.status(500).json({ error: err.message });
  } finally { db.release(); }
});

// ---- Zones (EEST sites) ----
const EEST_ZONE_TABLES = ['cameras', 'doors', 'servers', 'switches', 'storage', 'intrusion', 'stations', 'monitors'];

// The site names CAMS shows come from the client's assets. Any asset site
// name not yet in the zones table is added (named by the INT-21 rule, with the
// assets renamed to match), so the list EEST copies is the list CAMS shows.
const ASSET_SITE_TABLES = ['cameras', 'doors', 'servers', 'switches', 'storage', 'intrusion', 'stations', 'monitors', 'other_equipment', 'software'];
async function addAssetSiteZones(clientId) {
  const names = (await pool.query(ASSET_SITE_TABLES.map(t => `SELECT DISTINCT zone FROM ${t} WHERE client_id=$1 AND zone IS NOT NULL AND btrim(zone) <> ''`).join(' UNION '), [clientId])).rows.map(r => r.zone);
  for (const raw of names) {
    const name = siteNameCase(raw);
    if (name !== raw) for (const t of ASSET_SITE_TABLES) await pool.query(`UPDATE ${t} SET zone=$1 WHERE client_id=$2 AND zone=$3`, [name, clientId, raw]);
    await pool.query('INSERT INTO zones (client_id, name) VALUES ($1, $2) ON CONFLICT (client_id, name) DO NOTHING', [clientId, name]);
  }
}

// INT-26 (read-only): the client's assets with their site, for Operations Center's client Sites.
// Each asset's site is its zone text matched to the zones table (zone_id null when it has none).
// Each asset's status (Online/Offline) is included for Operations Center's offline counts.
app.get('/api/integrations/eest/site-assets', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const clientId = Number(req.query.client_id);
  if (!Number.isInteger(clientId) || clientId <= 0) return res.status(400).json({ error: 'client_id required' });
  try {
    const zones = (await pool.query('SELECT id, name FROM zones WHERE client_id=$1', [clientId])).rows;
    const zoneId = new Map(zones.map(z => [z.name.trim().toLowerCase(), z.id]));
    const out = [];
    for (const t of ASSET_SITE_TABLES) {
      const rows = (await pool.query(`SELECT a.id, a.name, a.zone, to_jsonb(a)->>'serial' AS serial, to_jsonb(a)->>'model' AS model, to_jsonb(a)->>'status' AS status FROM ${t} a WHERE a.client_id=$1 ORDER BY a.name`, [clientId])).rows;
      for (const r of rows) out.push({ type: t, id: r.id, name: r.name || '', model: r.model || null, serial: r.serial || null, status: r.status || null, zone: r.zone || null, zone_id: zoneId.get(String(r.zone || '').trim().toLowerCase()) ?? null });
    }
    res.json(out);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// INT-27 (read-only): one asset's current details, for Operations Center's device panel. 404 when
// CAMS no longer has it.
app.get('/api/integrations/eest/assets/:type/:id', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const type = String(req.params.type), id = Number(req.params.id);
  if (!ASSET_SITE_TABLES.includes(type) || !Number.isInteger(id) || id <= 0) return res.status(400).json({ error: 'Bad asset' });
  try {
    const a = (await pool.query(`SELECT to_jsonb(a) AS j FROM ${type} a WHERE a.id=$1`, [id])).rows[0]?.j;
    if (!a) return res.status(404).json({ error: 'Asset not found' });
    const zone = a.zone ? (await pool.query('SELECT id FROM zones WHERE client_id=$1 AND lower(trim(name))=lower(trim($2))', [a.client_id, a.zone])).rows[0] : null;
    res.json({ type, id, client_id: a.client_id, name: a.name || '', serial: a.serial || a.serial_number || null, mac: a.mac_address || a.mac || null, ip: a.ip_address || null, status: a.status || null, zone: a.zone || null, zone_id: zone ? zone.id : null });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// The client's zones with their EEST site links.
app.get('/api/integrations/eest/zone-links', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const clientId = Number(req.query.client_id);
  if (!Number.isInteger(clientId) || clientId <= 0) return res.status(400).json({ error: 'client_id required' });
  try { await addAssetSiteZones(clientId); res.json((await pool.query('SELECT id, name, eest_site_id FROM zones WHERE client_id=$1 ORDER BY name', [clientId])).rows); }
  catch (err) { res.status(500).json({ error: err.message }); }
});

// POST { client_id, name, eest_site_id } — a site created or renamed in EEST.
// The zone already linked to that site is renamed; otherwise a zone of that
// name is linked, or a new one created.
app.post('/api/integrations/eest/zones', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const clientId = Number(req.body.client_id);
  const name = siteNameCase(typeof req.body.name === 'string' ? req.body.name.slice(0, 200) : '');
  const siteId = typeof req.body.eest_site_id === 'string' ? req.body.eest_site_id.trim() : '';
  if (!Number.isInteger(clientId) || clientId <= 0 || !name || !siteId) return res.status(400).json({ error: 'client_id, name and eest_site_id are required' });
  try {
    if (!(await pool.query('SELECT 1 FROM clients WHERE id=$1', [clientId])).rowCount) return res.status(404).json({ error: 'Client not found' });
    const linked = (await pool.query('SELECT id, name FROM zones WHERE eest_site_id=$1', [siteId])).rows[0];
    if (linked) {
      if (linked.name !== name) await renameZone(clientId, linked.id, linked.name, name, req.user.username);
      return res.json({ id: linked.id, client_id: clientId, name, eest_site_id: siteId });
    }
    const same = (await pool.query('SELECT id, eest_site_id FROM zones WHERE client_id=$1 AND LOWER(TRIM(name))=LOWER($2) LIMIT 1', [clientId, name])).rows[0];
    if (same && !same.eest_site_id) {
      await pool.query('UPDATE zones SET eest_site_id=$1 WHERE id=$2', [siteId, same.id]);
      await logActivity(clientId, req.user.username, 'Updated', `Site ${name} linked to its Operations Center site`);
      return res.json({ id: same.id, client_id: clientId, name, eest_site_id: siteId });
    }
    if (same) return res.status(409).json({ error: `Site ${name} is already linked to another Operations Center site` });
    const created = (await pool.query('INSERT INTO zones (client_id, name, eest_site_id) VALUES ($1, $2, $3) RETURNING id', [clientId, name, siteId])).rows[0];
    await logActivity(clientId, req.user.username, 'Created', `Site ${name} added`);
    res.json({ id: created.id, client_id: clientId, name, eest_site_id: siteId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// PUT { eest_site_id } — links (or with null, unlinks) an existing zone.
app.put('/api/integrations/eest/zones/:id', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const siteId = req.body.eest_site_id ? String(req.body.eest_site_id).trim() : null;
  try {
    const zone = (await pool.query('SELECT id, client_id, name FROM zones WHERE id=$1', [req.params.id])).rows[0];
    if (!zone) return res.status(404).json({ error: 'Site not found' });
    if (siteId) await pool.query('UPDATE zones SET eest_site_id=NULL WHERE eest_site_id=$1 AND id<>$2', [siteId, zone.id]);
    await pool.query('UPDATE zones SET eest_site_id=$1 WHERE id=$2', [siteId, zone.id]);
    await logActivity(zone.client_id, req.user.username, 'Updated', `Site ${zone.name} ${siteId ? 'linked to' : 'unlinked from'} its Operations Center site`);
    res.json({ id: zone.id, client_id: zone.client_id, name: zone.name, eest_site_id: siteId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST { client_id, name } — a zone EEST's "Send to CAMS" needs that isn't
// linked to a site (typed in on the send). It isn't sent back to EEST as a
// site: these are usually install areas, not client sites.
app.post('/api/integrations/eest/zones/create', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const clientId = Number(req.body.client_id);
  const name = siteNameCase(typeof req.body.name === 'string' ? req.body.name.slice(0, 100) : '');
  if (!Number.isInteger(clientId) || clientId <= 0 || !name) return res.status(400).json({ error: 'client_id and name required' });
  try {
    const result = await pool.query('INSERT INTO zones (client_id,name) VALUES ($1,$2) ON CONFLICT (client_id,name) DO NOTHING RETURNING *', [clientId, name]);
    if (result.rows[0]) await logActivity(clientId, req.user.username, 'Created', `Site ${name} added`);
    res.json(result.rows[0] || { client_id: clientId, name });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// INT-21: a site (zone) name is trimmed and starts with a capital letter; the
// rest stays as typed ("main warehouse" -> "Main warehouse", "40 knutsford"
// stays as it is). Done on every save, typed here or arriving from EEST.
function siteNameCase(name) {
  const t = String(name == null ? '' : name).trim();
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : t;
}

// One-time (INT-21): existing site names follow the rule, with the zone on
// their assets (links are by id; a name already taken in another case is left
// and reported). Logs how many changed.
async function capitaliseZoneNamesOnce() {
  await pool.query('CREATE TABLE IF NOT EXISTS one_time_steps (name TEXT PRIMARY KEY, ran_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)');
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    const claim = await db.query("INSERT INTO one_time_steps (name) VALUES ('int21_site_names') ON CONFLICT (name) DO NOTHING RETURNING name");
    if (!claim.rowCount) { await db.query('ROLLBACK'); return; }
    const zones = (await db.query("SELECT id, client_id, name FROM zones WHERE name <> TRIM(name) OR LEFT(TRIM(name), 1) <> UPPER(LEFT(TRIM(name), 1)) ORDER BY id")).rows;
    const changed = [], skipped = [];
    for (const z of zones) {
      const name = siteNameCase(z.name);
      if (!name || (await db.query('SELECT 1 FROM zones WHERE client_id=$1 AND name=$2 AND id<>$3', [z.client_id, name, z.id])).rowCount) { skipped.push(z.name); continue; }
      await db.query('UPDATE zones SET name=$1 WHERE id=$2', [name, z.id]);
      for (const t of [...EEST_ZONE_TABLES, 'other_equipment', 'software']) await db.query(`UPDATE ${t} SET zone=$1 WHERE client_id=$2 AND zone=$3`, [name, z.client_id, z.name]);
      changed.push(`${z.name} -> ${name}`);
    }
    await db.query('COMMIT');
    console.log(`[int21] Site names now start with a capital letter: ${changed.length} changed${changed.length ? ' (' + changed.join('; ') + ')' : ''}${skipped.length ? `; ${skipped.length} left as they are (name already used): ${skipped.join('; ')}` : ''}.`);
  } catch (err) { await db.query('ROLLBACK').catch(() => {}); throw err; } finally { db.release(); }
}

// A zone's name is also the free-text zone on its assets, so a rename moves
// them too (and any user zone grants that name it).
async function renameZone(clientId, zoneId, oldName, newName, who) {
  const db = await pool.connect();
  try {
    await db.query('BEGIN');
    if ((await db.query('SELECT 1 FROM zones WHERE client_id=$1 AND name=$2 AND id<>$3', [clientId, newName, zoneId])).rowCount) throw Object.assign(new Error(`Site ${newName} already exists`), { status: 409 });
    await db.query('UPDATE zones SET name=$1 WHERE id=$2', [newName, zoneId]);
    for (const t of [...EEST_ZONE_TABLES, 'other_equipment', 'software']) await db.query(`UPDATE ${t} SET zone=$1 WHERE client_id=$2 AND zone=$3`, [newName, clientId, oldName]);
    await db.query('COMMIT');
  } catch (err) { await db.query('ROLLBACK').catch(() => {}); throw err; } finally { db.release(); }
  await logActivity(clientId, who, 'Updated', `Site ${oldName} renamed to ${newName}`);
}

// ---- Outbox: calls from CAMS to EEST ----
// kind 'client' / 'zone': send a CAMS-created client or zone to EEST and
// store the EEST id it comes back with. kind 'sr': a service request created
// or changed (EEST keeps one support task per SR). Rows are keyed by what
// they refer to, so several changes before a send go as one, with the latest
// data read at send time.
const EEST_MAX_ATTEMPTS = 12;
let eestOutboxRunning = false;

function queueEest(kind, ref) {
  if (!dbConnected || !eestBase() || !eestKey()) return;
  pool.query(`INSERT INTO eest_outbox (kind, ref) VALUES ($1, $2) ON CONFLICT (kind, ref) WHERE status = 'pending' DO UPDATE SET next_try_at = CURRENT_TIMESTAMP`, [kind, String(ref)])
    .then(() => setImmediate(runEestOutbox))
    .catch(err => console.error(`Couldn't queue ${kind} ${ref} for EEST:`, err.message));
}

class EestCallError extends Error { constructor(msg, permanent) { super(msg); this.permanent = permanent; } }
async function callEest(method, p, body) {
  let r;
  try {
    r = await fetch(eestBase() + '/api/integrations/cams' + p, {
      method, headers: { 'Content-Type': 'application/json', 'X-Integration-Key': eestKey() },
      body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(15000),
    });
  } catch (err) { throw new EestCallError(`Couldn't reach Operations Center (${err.message})`, false); }
  let data = {};
  try { data = await r.json(); } catch (e) { data = {}; }
  // 4xx other than 401/408/429 won't fix themselves by retrying.
  if (!r.ok) throw new EestCallError((data && data.error) || `Operations Center returned ${r.status}`, r.status >= 400 && r.status < 500 && ![401, 408, 429].includes(r.status));
  return data;
}

const EEST_SENDERS = {
  // INT-7: logos changed in CAMS's client form go to the linked EEST client (latest change wins there).
  // A client still on the repo's logo files (logo-<slug>full.png, logo-<slug>.png) sends those,
  // and one never changed in CAMS sends an old stamp, so anything set in EEST wins.
  async 'client-logos'(ref) {
    const c = (await pool.query('SELECT id, name, eest_client_id, logo_url, logo_full_url, logo_dark_url, logo_full_dark_url, logo_display, logos_updated_at FROM clients WHERE id=$1', [ref])).rows[0];
    if (!c || !c.eest_client_id) return;
    const logos = clientLogosOut(c);
    const slug = String(c.name || '').toLowerCase().replace(/[^a-z0-9]/g, '');
    const repoFile = f => { try { const b = fs.readFileSync(path.join(__dirname, f)); return b.length <= CLIENT_LOGO_MAX_BYTES ? 'data:image/png;base64,' + b.toString('base64') : null; } catch { return null; } };
    if (slug && !logos.full) logos.full = repoFile(`logo-${slug}full.png`);
    if (slug && !logos.icon) logos.icon = repoFile(`logo-${slug}.png`);
    if (!logos.full && !logos.icon && !logos.full_dark && !logos.icon_dark) return;
    if (!logos.updated_at) logos.updated_at = '1970-01-01T00:00:00.000Z';
    await callEest('PUT', '/clients/logos', { cams_client_id: c.id, logos });
  },
  async client(ref) {
    const c = (await pool.query('SELECT id, name, eest_client_id FROM clients WHERE id=$1', [ref])).rows[0];
    if (!c || c.eest_client_id) return;
    const r = await callEest('POST', '/clients', { cams_client_id: c.id, name: c.name });
    if (r && r.eest_client_id) {
      await pool.query('UPDATE clients SET eest_client_id=$1 WHERE id=$2 AND eest_client_id IS NULL', [r.eest_client_id, c.id]);
      await logActivity(c.id, 'CAMS', 'Updated', `Client ${c.name} sent to Operations Center and linked`);
    }
  },
  async zone(ref) {
    const z = (await pool.query('SELECT z.id, z.name, z.eest_site_id, z.client_id, c.eest_client_id FROM zones z JOIN clients c ON c.id = z.client_id WHERE z.id=$1', [ref])).rows[0];
    if (!z || z.eest_site_id) return;
    if (!z.eest_client_id) throw new EestCallError("Its client isn't linked to Operations Center yet", false);
    const r = await callEest('POST', '/sites', { cams_client_id: z.client_id, cams_zone_id: z.id, name: z.name });
    if (r && r.eest_site_id) {
      await pool.query('UPDATE zones SET eest_site_id=$1 WHERE id=$2 AND eest_site_id IS NULL', [r.eest_site_id, z.id]);
      await logActivity(z.client_id, 'CAMS', 'Updated', `Site ${z.name} sent to Operations Center and linked`);
    }
  },
  async sr(ref) {
    const sr = (await pool.query('SELECT * FROM service_requests WHERE id=$1', [ref])).rows[0];
    if (!sr || isDemoSr(sr)) return;
    await callEest('POST', '/service-requests', {
      id: sr.id, sr_id: sr.sr_id, client_id: sr.client_id, client: sr.client, site: sr.site, category: sr.category,
      subject: sr.subject, body: sr.body, priority: sr.priority, status: sr.status, created_by: sr.created_by,
      assigned_to: sr.assigned_to, url: process.env.APP_URL || 'https://e-tech-cams.up.railway.app'
    });
  },
  // A client's answer from "Needs your attention" (FEAT-006): a maintenance
  // visit, site access or a renewal quote request.
  async attention(ref) {
    const a = (await pool.query('SELECT a.*, c.eest_client_id FROM client_attention_actions a JOIN clients c ON c.id = a.client_id WHERE a.id=$1', [ref])).rows[0];
    if (!a || a.kind === 'maintenance') return;
    const d = a.detail || {};
    const user = { name: await nameForEmail(a.user_email || ''), email: a.user_email || '' };
    if (a.kind === 'quote') {
      await callEest('POST', '/renewals/quote-request', { cams_client_id: a.client_id, items: d.items || [], user });
      return;
    }
    if (!a.eest_client_id) throw new EestCallError("The client isn't linked to Operations Center", true);
    const base = `/client/${encodeURIComponent(a.eest_client_id)}`;
    if (a.kind === 'visit') await callEest('POST', `${base}/visits/${encodeURIComponent(d.taskId)}/answer`, { answer: d.status === 'confirmed' ? 'confirm' : 'suggest', date: d.date, note: d.note, user });
    else if (a.kind === 'access') await callEest('POST', `${base}/projects/${encodeURIComponent(d.projectId)}/site-access`, { answer: d.status === 'confirmed' ? 'confirm' : 'problem', note: d.note, user });
  },
  // One SR chat message (FEAT-005), shown on the SR's EEST support task as a comment.
  async 'sr-message'(ref) {
    const m = (await pool.query('SELECT m.*, s.is_demo FROM sr_messages m JOIN service_requests s ON s.id = m.sr_id WHERE m.id=$1', [ref])).rows[0];
    if (!m || isDemoSr(m)) return;
    await callEest('POST', '/service-requests/messages', {
      message_id: m.id, request_id: m.sr_id, side: m.author_side, author: m.author_name, body: m.body, created_at: m.created_at
    });
  },
};

async function runEestOutbox() {
  if (eestOutboxRunning || !dbConnected || !eestBase() || !eestKey()) return;
  eestOutboxRunning = true;
  try {
    const due = (await pool.query(`SELECT id, kind, ref, attempts FROM eest_outbox WHERE status = 'pending' AND next_try_at <= CURRENT_TIMESTAMP ORDER BY id LIMIT 25`)).rows;
    for (const row of due) {
      try {
        const send = EEST_SENDERS[row.kind];
        if (!send) throw new EestCallError('Unknown kind ' + row.kind, true);
        await send(row.ref);
        await pool.query(`UPDATE eest_outbox SET status = 'sent', sent_at = CURRENT_TIMESTAMP, last_error = NULL, attempts = attempts + 1 WHERE id = $1`, [row.id]);
        await pool.query(`DELETE FROM eest_outbox WHERE kind = $1 AND ref = $2 AND status = 'failed'`, [row.kind, row.ref]);
      } catch (err) {
        const attempts = row.attempts + 1;
        const failed = err.permanent || attempts >= EEST_MAX_ATTEMPTS;
        // 1, 2, 4 … minutes, at most 6 hours apart.
        const waitMin = Math.min(360, Math.pow(2, attempts - 1));
        await pool.query(`UPDATE eest_outbox SET attempts = $2, last_error = $3, last_error_at = CURRENT_TIMESTAMP, status = $4, next_try_at = CURRENT_TIMESTAMP + ($5 || ' minutes')::interval WHERE id = $1`,
          [row.id, attempts, String(err.message || err).slice(0, 500), failed ? 'failed' : 'pending', String(waitMin)]);
        if (failed) console.error(`EEST sync gave up on ${row.kind} ${row.ref}:`, err.message);
      }
    }
    // Sent rows are kept a month for the status page.
    await pool.query(`DELETE FROM eest_outbox WHERE status = 'sent' AND sent_at < CURRENT_TIMESTAMP - INTERVAL '30 days'`);
  } catch (err) {
    console.error('EEST outbox run failed:', err.message);
  } finally { eestOutboxRunning = false; }
}
setInterval(runEestOutbox, 60 * 1000);

// Status for admins (Files & Logs): last successful send, what's waiting, and
// what gave up, with the error. Never the key.
app.get('/api/eest-link/status', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const configured = !!(eestBase() && eestKey());
    const s = (await pool.query(`SELECT MAX(sent_at) AS last_sync, COUNT(*) FILTER (WHERE status = 'pending')::int AS pending, COUNT(*) FILTER (WHERE status = 'failed')::int AS failed FROM eest_outbox`)).rows[0];
    const problems = (await pool.query(`SELECT o.id, o.kind, o.ref, o.status, o.attempts, o.last_error, o.last_error_at,
        CASE o.kind WHEN 'client' THEN (SELECT name FROM clients WHERE id::text = o.ref) WHEN 'zone' THEN (SELECT name FROM zones WHERE id::text = o.ref) WHEN 'sr' THEN (SELECT sr_id FROM service_requests WHERE id::text = o.ref) END AS label
      FROM eest_outbox o WHERE o.status = 'failed' OR (o.status = 'pending' AND o.last_error IS NOT NULL) ORDER BY o.last_error_at DESC NULLS LAST LIMIT 20`)).rows;
    const links = (await pool.query(`SELECT COUNT(*)::int AS clients, COUNT(eest_client_id)::int AS linked FROM clients`)).rows[0];
    res.json({ configured, eest_url: eestBase() || null, last_sync: s.last_sync, pending: s.pending, failed: s.failed, problems, clients: links.clients, linked_clients: links.linked });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Puts everything that gave up back in the queue and sends now.
app.post('/api/eest-link/retry', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    // One row per item: older failures of the same item go, and an item
    // already waiting is just sent now.
    await pool.query(`DELETE FROM eest_outbox f WHERE f.status = 'failed' AND (f.id < (SELECT MAX(id) FROM eest_outbox g WHERE g.kind = f.kind AND g.ref = f.ref AND g.status = 'failed')
      OR EXISTS (SELECT 1 FROM eest_outbox p WHERE p.kind = f.kind AND p.ref = f.ref AND p.status = 'pending'))`);
    const r = await pool.query(`UPDATE eest_outbox SET status = 'pending', attempts = 0, next_try_at = CURRENT_TIMESTAMP WHERE status IN ('failed', 'pending')`);
    await logActivity(1, req.user.username, 'Updated', 'Operations Center link: retried ' + r.rowCount + ' waiting item' + (r.rowCount === 1 ? '' : 's'));
    runEestOutbox();
    res.json({ retried: r.rowCount });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Commissioned devices (INT-2) ----
// EEST sends a device when it passes commissioning (and again when its
// details change, or on a manual "Send to CAMS"). Every asset table has
// eest_device_id; a device already sent is updated in place, never added
// twice. On an update a field changes only when EEST's value is non-empty and
// differs from what EEST sent last time, so a value someone set in CAMS by
// hand is kept until EEST has a newer one. eest_asset_sources keeps where it
// came from (shown to staff only), the last values sent, and whether the
// device was later removed in EEST (flagged for review, never deleted).
// Doors normally come as parts (see upsertEestDoorPart); the doors list here
// is for a door sent whole.
const EEST_ASSET_COLUMNS = {
  cameras: ['name', 'model', 'manufacturer', 'resolution', 'ip_address', 'mac_address', 'warranty', 'login_username', 'login_password', 'comments'],
  doors: ['name', 'tech', 'reader', 'lock_type', 'ip_address', 'mac_address', 'controller_type', 'door_swing', 'access_type', 'anti_passback', 'install_date', 'controller_warranty_expiry', 'reader_warranty_expiry', 'lock_warranty_expiry', 'comments'],
  servers: ['name', 'make', 'model', 'serial', 'warranty_expiry', 'comments'],
  storage: ['name', 'type', 'make', 'model', 'serial', 'warranty_expiry', 'comments'],
  switches: ['name', 'model', 'firmware', 'ip_address', 'mac_address', 'warranty_expiry', 'comments'],
  intrusion: ['name', 'module', 'sensor_type', 'ip_address', 'warranty_expiry', 'comments'],
  // Stations and monitors have no comments column.
  stations: ['name', 'make', 'model', 'ip_address', 'install_date', 'warranty_expiry'],
  monitors: ['name', 'make', 'model', 'install_date', 'warranty_expiry'],
  software: ['name', 'vendor', 'version', 'warranty_expiry', 'comments'],
  // R1: UPS, intercoms, patch panels, racks and other devices with no type of their own.
  other_equipment: ['name', 'type', 'make', 'model', 'serial', 'ip_address', 'mac_address', 'warranty_expiry', 'comments'],
};
const EEST_DATE_COLUMNS = new Set(['warranty', 'warranty_expiry', 'install_date', 'controller_warranty_expiry', 'reader_warranty_expiry', 'lock_warranty_expiry']);
const EEST_ASSET_LABEL = { cameras: 'Camera', doors: 'Door', servers: 'Server', storage: 'Storage device', switches: 'Switch', intrusion: 'Intrusion device', stations: 'Station', monitors: 'Monitor', software: 'Software', other_equipment: 'Equipment' };

function eestValue(col, v) {
  if (v === undefined || v === null) return '';
  let s = String(v).trim().slice(0, 500);
  if (!s) return '';
  if (col === 'mac_address') s = formatMac(s);
  if (EEST_DATE_COLUMNS.has(col)) s = parseExpiryDate(s) || '';
  return s;
}

// What's kept of a value sent: login passwords only as a hash.
const eestSentForm = (c, v) => (c === 'login_password' && v ? 'sha256:' + crypto.createHash('sha256').update(v).digest('hex') : v);

// Zone: a linked zone by id, else by name (created if new).
async function eestZoneFor(d, clientId) {
  let zone = '';
  const zoneId = Number(d.zone_id);
  if (Number.isInteger(zoneId) && zoneId > 0) zone = ((await pool.query('SELECT name FROM zones WHERE id=$1 AND client_id=$2', [zoneId, clientId])).rows[0] || {}).name || '';
  if (!zone) zone = siteNameCase(typeof d.zone === 'string' ? d.zone.slice(0, 100) : '');
  if (zone) await pool.query('INSERT INTO zones (client_id,name) VALUES ($1,$2) ON CONFLICT (client_id,name) DO NOTHING', [clientId, zone]);
  return zone;
}

async function upsertEestDevice(d, who) {
  const type = d && d.type;
  const cols = EEST_ASSET_COLUMNS[type];
  const eestId = typeof d.eest_device_id === 'string' ? d.eest_device_id.trim() : '';
  const clientId = Number(d.client_id);
  if (!cols || !eestId || !Number.isInteger(clientId) || clientId <= 0) throw Object.assign(new Error('type, eest_device_id and client_id are required'), { status: 400 });
  if (!(await pool.query('SELECT 1 FROM clients WHERE id=$1', [clientId])).rowCount) throw Object.assign(new Error('CAMS client not found'), { status: 404 });
  if (type === 'doors' && d.part !== undefined) return upsertEestDoorPart(d, eestId, clientId, who);
  const fields = d.fields || {};
  const values = {};
  for (const c of cols) values[c] = eestValue(c, fields[c]);
  // FEAT-012: software keeps its site too, when it has one.
  values.zone = await eestZoneFor(d, clientId);
  values.client_id = String(clientId);
  const src = d.source || {};
  const installedOn = eestValue('install_date', src.installed_on) || null;
  const existing = (await pool.query(`SELECT * FROM ${type} WHERE eest_device_id=$1`, [eestId])).rows[0];
  let assetId, created = false, changed = [];
  if (!existing) {
    // Other equipment has no status or service due.
    const plain = type === 'other_equipment';
    const insertCols = plain ? ['eest_device_id'] : ['eest_device_id', 'status'], params = plain ? [eestId] : [eestId, 'Online'];
    for (const [c, v] of Object.entries(values)) { if (v === '') continue; insertCols.push(c); params.push(c === 'client_id' ? clientId : v); }
    let sql = `INSERT INTO ${type} (${insertCols.join(',')}) VALUES (${insertCols.map((_, i) => '$' + (i + 1)).join(',')}`;
    if (type !== 'software' && !plain) {
      // Next Service Due = install date + the client's maintenance interval
      // (3 months, or its SLA's); from today without an install date.
      insertCols.push('next_service_due'); params.push(installedOn, clientId);
      const months = slaMonthsSql(`$${params.length}::int`);
      sql = `INSERT INTO ${type} (${insertCols.join(',')}) VALUES (${insertCols.slice(0, -1).map((_, i) => '$' + (i + 1)).join(',')}, (COALESCE($${params.length - 1}::date, CURRENT_DATE) + make_interval(months => ${months}))::date`;
    }
    assetId = (await pool.query(sql + ') RETURNING id', params)).rows[0].id;
    created = true;
  } else {
    assetId = existing.id;
    const before = (await pool.query('SELECT last_sent FROM eest_asset_sources WHERE asset_table=$1 AND asset_id=$2', [type, String(assetId)])).rows[0];
    const last = (before && before.last_sent) || {};
    const sets = [], params = [];
    for (const [c, v] of Object.entries(values)) {
      if (v === '' || eestSentForm(c, v) === (last[c] || '')) continue;
      const cur = existing[c] instanceof Date ? exportDate(existing[c]) : existing[c] == null ? '' : String(existing[c]);
      if (cur === v) continue;
      params.push(c === 'client_id' ? clientId : v); sets.push(`${c}=$${params.length}`); changed.push(c);
    }
    if (sets.length) {
      params.push(assetId);
      // Software rows have no updated_at.
      await pool.query(`UPDATE ${type} SET ${sets.join(',')}${type === 'software' ? '' : ', updated_at=CURRENT_TIMESTAMP'} WHERE id=$${params.length}`, params);
    }
  }
  const lastSent = Object.fromEntries(Object.entries(values).map(([c, v]) => [c, eestSentForm(c, v)]));
  await pool.query(`INSERT INTO eest_asset_sources (asset_table, asset_id, eest_device_id, installed_by, installed_on, project_id, project_name, project_url, serial, firmware, last_sent, removed_in_eest_at, updated_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,NULL,CURRENT_TIMESTAMP)
    ON CONFLICT (asset_table, asset_id) DO UPDATE SET eest_device_id=EXCLUDED.eest_device_id, installed_by=EXCLUDED.installed_by, installed_on=EXCLUDED.installed_on,
      project_id=EXCLUDED.project_id, project_name=EXCLUDED.project_name, project_url=EXCLUDED.project_url, serial=EXCLUDED.serial, firmware=EXCLUDED.firmware,
      last_sent=EXCLUDED.last_sent, removed_in_eest_at=NULL, updated_at=CURRENT_TIMESTAMP`,
    [type, String(assetId), eestId, String(src.installed_by || '').slice(0, 120) || null, installedOn, src.project_id ? String(src.project_id) : null,
      String(src.project_name || '').slice(0, 200) || null, /^https?:\/\//.test(String(src.project_url || '')) ? String(src.project_url).slice(0, 500) : null,
      eestValue('serial', src.serial) || null, eestValue('firmware', src.firmware) || null, JSON.stringify(lastSent)]);
  const label = `${EEST_ASSET_LABEL[type]} ${values.name || (existing && existing.name) || ''}`.trim();
  if (created) await logActivity(clientId, who, 'Created', `${label} added from Operations Center${src.project_name ? ' project ' + src.project_name : ''}`);
  else if (changed.length) await logActivity(clientId, who, 'Updated', `${label} updated from Operations Center: ${changed.map(c => c === 'login_password' ? 'login password' : c.replace(/_/g, ' ')).join(', ')}`);
  return { eest_device_id: eestId, type, id: assetId, created, changed };
}

// ---- Door parts (EEST devices for access control) ----
// In EEST a door isn't a device: its reader, lock, controller and other door
// hardware (exit buttons, door contacts) are, and each belongs to a door by
// name in its zone (a controller can serve several). Each part fills in its
// doors' records: reader -> reader (model) and reader warranty; lock -> lock
// type and lock warranty; controller -> controller type, IP, MAC and
// controller warranty. Swing, access type and anti-passback are the door's
// own details. A door is matched on eest_door_id, else (a door sent whole
// before) on the part's eest_device_id, else by name in its zone, else
// created. Same rules as every EEST device: an empty value never blanks one,
// and a value set by hand stays until EEST sends a newer one. Technician and
// install date fill in only while empty (the first part sets them).
const DOOR_PART_COLUMNS = {
  reader: ['reader', 'reader_warranty_expiry'],
  lock: ['lock_type', 'lock_warranty_expiry'],
  controller: ['controller_type', 'ip_address', 'mac_address', 'controller_warranty_expiry'],
  other: [],
};
const DOOR_FILL_ONLY = ['tech', 'install_date'];

async function upsertEestDoorPart(d, eestId, clientId, who) {
  const part = d.part;
  if (!Object.prototype.hasOwnProperty.call(DOOR_PART_COLUMNS, part)) throw Object.assign(new Error('part must be reader, lock, controller or other'), { status: 400 });
  const doors = Array.isArray(d.doors) ? d.doors.slice(0, 50) : [];
  if (!doors.length) throw Object.assign(new Error('doors must list the door(s) this part belongs to'), { status: 400 });
  const zone = await eestZoneFor(d, clientId);
  const fields = d.fields || {};
  const src = d.source || {};
  const installedOn = eestValue('install_date', src.installed_on) || null;
  const ids = [], changedAll = new Set();
  let anyCreated = false;
  for (const door of doors) {
    const doorKey = door && typeof door.eest_door_id === 'string' ? door.eest_door_id.trim().slice(0, 100) : '';
    const doorName = eestValue('name', door && door.name);
    if (!doorKey || !doorName) throw Object.assign(new Error('Each door needs eest_door_id and name'), { status: 400 });
    const values = { name: doorName, door_swing: eestValue('door_swing', door.door_swing), access_type: eestValue('access_type', door.access_type), anti_passback: eestValue('anti_passback', door.anti_passback) };
    for (const c of DOOR_PART_COLUMNS[part]) values[c] = eestValue(c, fields[c]);
    const fill = Object.fromEntries(DOOR_FILL_ONLY.map(c => [c, eestValue(c, fields[c])]));
    const existing = (await pool.query('SELECT * FROM doors WHERE eest_door_id=$1', [doorKey])).rows[0]
      || (await pool.query('SELECT * FROM doors WHERE eest_device_id=$1 AND eest_door_id IS NULL', [eestId])).rows[0]
      || (await pool.query(`SELECT * FROM doors WHERE client_id=$1 AND LOWER(COALESCE(zone,''))=LOWER($2) AND LOWER(name)=LOWER($3) AND eest_door_id IS NULL ORDER BY id LIMIT 1`, [clientId, zone, doorName])).rows[0];
    let doorId, created = false;
    const changed = [];
    if (!existing) {
      const row = { eest_door_id: doorKey, status: 'Online', client_id: clientId, zone, ...values, ...fill };
      const cols = Object.keys(row).filter(c => row[c] !== '');
      const params = cols.map(c => row[c]);
      params.push(installedOn, clientId);
      doorId = (await pool.query(`INSERT INTO doors (${cols.join(',')}, next_service_due) VALUES (${cols.map((_, i) => '$' + (i + 1)).join(',')},
        (COALESCE($${params.length - 1}::date, CURRENT_DATE) + make_interval(months => ${slaMonthsSql(`$${params.length}::int`)}))::date) RETURNING id`, params)).rows[0].id;
      created = anyCreated = true;
    } else {
      doorId = existing.id;
      const before = (await pool.query(`SELECT last_sent FROM eest_asset_sources WHERE asset_table='doors' AND asset_id=$1`, [String(doorId)])).rows[0];
      const last = (before && before.last_sent) || {};
      const sets = [], params = [];
      const cur = c => (existing[c] instanceof Date ? exportDate(existing[c]) : existing[c] == null ? '' : String(existing[c]));
      for (const [c, v] of Object.entries({ ...values, zone })) {
        if (v === '' || v === (last[c] || '') || cur(c) === v) continue;
        params.push(v); sets.push(`${c}=$${params.length}`); changed.push(c);
      }
      for (const [c, v] of Object.entries(fill)) {
        if (v === '' || cur(c) !== '') continue;
        params.push(v); sets.push(`${c}=$${params.length}`); changed.push(c);
      }
      if (!existing.eest_door_id) { params.push(doorKey); sets.push(`eest_door_id=$${params.length}`); }
      if (sets.length) {
        params.push(doorId);
        await pool.query(`UPDATE doors SET ${sets.join(',')}, updated_at=CURRENT_TIMESTAMP WHERE id=$${params.length}`, params);
      }
    }
    await pool.query(`INSERT INTO eest_door_parts (eest_device_id, door_id, part) VALUES ($1,$2,$3)
      ON CONFLICT (eest_device_id, door_id) DO UPDATE SET part=EXCLUDED.part, updated_at=CURRENT_TIMESTAMP`, [eestId, doorId, part]);
    // last_sent is kept per door, merged across its parts.
    const lastSent = Object.fromEntries(Object.entries({ ...values, zone }).filter(([, v]) => v !== ''));
    await pool.query(`INSERT INTO eest_asset_sources (asset_table, asset_id, eest_device_id, installed_by, installed_on, project_id, project_name, project_url, last_sent, removed_in_eest_at, updated_at)
      VALUES ('doors',$1,$2,$3,$4,$5,$6,$7,$8,NULL,CURRENT_TIMESTAMP)
      ON CONFLICT (asset_table, asset_id) DO UPDATE SET eest_device_id=EXCLUDED.eest_device_id, installed_by=COALESCE(eest_asset_sources.installed_by, EXCLUDED.installed_by),
        installed_on=COALESCE(eest_asset_sources.installed_on, EXCLUDED.installed_on), project_id=EXCLUDED.project_id, project_name=EXCLUDED.project_name, project_url=EXCLUDED.project_url,
        last_sent=COALESCE(eest_asset_sources.last_sent, '{}'::jsonb) || EXCLUDED.last_sent, removed_in_eest_at=NULL, updated_at=CURRENT_TIMESTAMP`,
      [String(doorId), eestId, String(src.installed_by || '').slice(0, 120) || null, installedOn, src.project_id ? String(src.project_id) : null,
        String(src.project_name || '').slice(0, 200) || null, /^https?:\/\//.test(String(src.project_url || '')) ? String(src.project_url).slice(0, 500) : null, JSON.stringify(lastSent)]);
    const label = `Door ${doorName}`;
    if (created) await logActivity(clientId, who, 'Created', `${label} added from Operations Center (${part})${src.project_name ? ' project ' + src.project_name : ''}`);
    else if (changed.length) await logActivity(clientId, who, 'Updated', `${label} updated from Operations Center (${part}): ${changed.map(c => c.replace(/_/g, ' ')).join(', ')}`);
    ids.push(doorId);
    changed.forEach(c => changedAll.add(c));
  }
  return { eest_device_id: eestId, type: 'doors', id: ids[0], ids, created: anyCreated, changed: [...changedAll] };
}

// POST { devices: [{ eest_device_id, type, client_id, zone_id?, zone?, fields, source }] }
// A door part also has part (reader|lock|controller|other) and doors:
// [{ eest_door_id, name, door_swing, access_type, anti_passback }].
// Returns one result per device, in order; one failing doesn't stop the rest.
// INT-13: Operations Center raised something it needs from the client (a constraint shown to them),
// or it's 3 days before it's needed. Emailed to the client's contact (the client's email, else its
// active client admins), with their email settings (FEAT-010). Operations Center never sends these
// for demo projects. Answers which addresses it went to.
function buildConstraintNotice(b) {
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  const when = b.needed_by ? escapeHtml(nudgeDate(b.needed_by)) : '';
  const reminder = b.kind === 'constraint-reminder';
  return `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2937;line-height:1.5;">
<p>Hello,</p>
<p>${reminder ? `A reminder: for <b>${escapeHtml(b.project_name || 'your project')}</b>, E-Tech needs the following from you${when ? ` by <b>${when}</b>` : ''}.` : `For <b>${escapeHtml(b.project_name || 'your project')}</b>, E-Tech needs the following from you${when ? ` by <b>${when}</b>` : ''}.`}</p>
<p style="border-left:3px solid #f59e0b;padding:6px 12px;background:#fffbeb;"><b>${escapeHtml(b.title)}</b>${b.site ? `<br>Site: ${escapeHtml(b.site)}` : ''}${b.details ? `<br>${escapeHtml(b.details).replace(/\n/g, '<br>')}` : ''}</p>
<p>Once it's arranged, mark it arranged on the project in CAMS, or ask us a question there.</p>
<p><a href="${appUrl}/" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:6px;font-weight:600;">Open CAMS</a></p>
<p>E-Tech Systems Support</p>
</div>`;
}
// INT-14: a finished project's Handover Pack is ready to download in CAMS (sent once by Operations
// Center, never for demo projects).
function buildHandoverNotice(b) {
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  return `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2937;line-height:1.5;">
<p>Hello,</p>
<p>The handover pack for <b>${escapeHtml(b.project_name || 'your project')}</b> is ready. It lists the equipment we installed at each site, with as-installed photos, the warranty schedule and how to get support.</p>
<p>Download it from the project in CAMS: the PDF, and the photos and documents (ZIP).</p>
<p><a href="${appUrl}/" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:6px;font-weight:600;">Open CAMS</a></p>
<p>E-Tech Systems Support</p>
</div>`;
}
app.post('/api/integrations/eest/client-notices', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const b = req.body || {};
  const clientId = parseInt(b.client_id, 10);
  if (!clientId || typeof b.title !== 'string' || !b.title.trim()) return res.status(400).json({ error: 'client_id and title are required' });
  if (b.kind !== 'constraint-raised' && b.kind !== 'constraint-reminder' && b.kind !== 'handover-ready') return res.status(400).json({ error: 'Unknown notice' });
  const handover = b.kind === 'handover-ready';
  const pref = handover ? 'handover_packs' : 'project_requests';
  if (b.needed_by != null && !/^\d{4}-\d{2}-\d{2}$/.test(String(b.needed_by))) return res.status(400).json({ error: 'needed_by must be a date' });
  try {
    const c = (await pool.query('SELECT id, name, email FROM clients WHERE id=$1', [clientId])).rows[0];
    if (!c) return res.status(404).json({ error: 'Client not found' });
    // FEAT-020: a reminder brings the request back for everyone at the client who hid it.
    if (b.kind === 'constraint-reminder' && typeof b.constraint_id === 'string' && b.constraint_id) {
      await pool.query('DELETE FROM portal_dismissals WHERE item_key=$1 AND user_id IN (SELECT id FROM users WHERE client_id=$2)', ['need:' + b.constraint_id.slice(0, 100), clientId]);
    }
    const contact = normaliseEmails([c.email]);
    const base = contact.length ? contact : (await pool.query("SELECT LOWER(email) AS email FROM users WHERE client_id=$1 AND role='client_admin' AND status='active'", [clientId])).rows.map(u => u.email);
    const to = await filterByEmailPref(base, pref);
    if (!to.length) return res.json({ sentTo: [] });
    const token = await getValidGraphToken().catch(() => null);
    if (!token) return res.status(503).json({ error: 'Shared mailbox not connected' });
    const subject = handover ? `Your handover pack for ${String(b.project_name || b.title).trim().slice(0, 150)} is ready`
      : (b.kind === 'constraint-reminder' ? 'Reminder: ' : 'E-Tech needs something from you: ') + String(b.title).trim().slice(0, 150);
    const html = handover ? buildHandoverNotice(b) : buildConstraintNotice({ ...b, title: String(b.title).trim().slice(0, 200), details: typeof b.details === 'string' ? b.details.slice(0, 4000) : '' });
    const sentTo = [];
    for (const addr of to) {
      try { await postGraphMail(addr, subject, html + await emailPrefsFooter(addr, pref), `Bearer ${token}`); sentTo.push(addr); }
      catch (err) { console.error(`${handover ? 'Handover pack' : 'Project request'} email to a contact of client ${clientId} failed:`, err.response?.data?.error?.message || err.message); }
    }
    if (!sentTo.length) return res.status(502).json({ error: 'The email could not be sent' });
    await logActivity(clientId, 'Operations Center', 'Emailed', handover ? `Handover pack ready: ${String(b.project_name || b.title).trim().slice(0, 200)}` : `${b.kind === 'constraint-reminder' ? 'Reminder' : 'Request'} sent: ${String(b.title).trim().slice(0, 200)}`);
    res.json({ sentTo });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/integrations/eest/assets', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const devices = Array.isArray(req.body.devices) ? req.body.devices.slice(0, 500) : null;
  if (!devices || !devices.length) return res.status(400).json({ error: 'devices must be a non-empty list' });
  const results = [];
  for (const d of devices) {
    try { results.push(await upsertEestDevice(d, req.user.username)); }
    catch (err) { results.push({ eest_device_id: d && d.eest_device_id, error: err.message, status: err.status || 500 }); }
  }
  res.json({ results });
});

// POST { eest_device_id, project_name? } — the device was deleted in EEST
// after it was sent. The CAMS asset stays, flagged for staff to review.
app.post('/api/integrations/eest/assets/removed', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const eestId = typeof req.body.eest_device_id === 'string' ? req.body.eest_device_id.trim() : '';
  if (!eestId) return res.status(400).json({ error: 'eest_device_id is required' });
  try {
    let flagged = 0;
    const doorsFlagged = new Set();
    // A door part: each door it filled in is flagged.
    const parts = (await pool.query('SELECT p.door_id, p.part, d.name, d.client_id FROM eest_door_parts p JOIN doors d ON d.id = p.door_id WHERE p.eest_device_id=$1', [eestId])).rows;
    for (const p of parts) {
      await pool.query(`INSERT INTO eest_asset_sources (asset_table, asset_id, eest_device_id, removed_in_eest_at) VALUES ('doors',$1,$2,CURRENT_TIMESTAMP)
        ON CONFLICT (asset_table, asset_id) DO UPDATE SET removed_in_eest_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP`, [String(p.door_id), eestId]);
      await pool.query('DELETE FROM eest_door_parts WHERE eest_device_id=$1 AND door_id=$2', [eestId, p.door_id]);
      await logActivity(p.client_id, req.user.username, 'Updated', `Door ${p.name}: its ${p.part === 'other' ? 'door hardware' : p.part} was removed in Operations Center${req.body.project_name ? ' (project ' + String(req.body.project_name).slice(0, 200) + ')' : ''}: flagged for review`);
      doorsFlagged.add(p.door_id);
      flagged++;
    }
    for (const t of Object.keys(EEST_ASSET_COLUMNS)) {
      const a = (await pool.query(`SELECT id, name, client_id FROM ${t} WHERE eest_device_id=$1`, [eestId])).rows[0];
      if (!a || (t === 'doors' && doorsFlagged.has(a.id))) continue;
      await pool.query(`INSERT INTO eest_asset_sources (asset_table, asset_id, eest_device_id, removed_in_eest_at) VALUES ($1,$2,$3,CURRENT_TIMESTAMP)
        ON CONFLICT (asset_table, asset_id) DO UPDATE SET removed_in_eest_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP`, [t, String(a.id), eestId]);
      await logActivity(a.client_id, req.user.username, 'Updated', `${EEST_ASSET_LABEL[t]} ${a.name} was removed in Operations Center${req.body.project_name ? ' (project ' + String(req.body.project_name).slice(0, 200) + ')' : ''}: flagged for review`);
      flagged++;
    }
    res.json({ flagged });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Service due → maintenance visits (INT-3) ----
// Once a day CAMS sends EEST every asset due for service in the next 21 days
// (and any overdue), grouped by client and zone. EEST books one maintenance
// visit per site for clients on a maintenance SLA (an SLA lead for the rest).
// As each device is ticked off there, EEST calls /assets/serviced, which sets
// Next Service Due to today + 3 months, as "Serviced today" does.
const SERVICE_DUE_WINDOW_DAYS = 21;

async function serviceDuePayload() {
  const until = jamaicaToday(new Date(Date.now() + SERVICE_DUE_WINDOW_DAYS * 86400000));
  const rows = [];
  for (const t of EEST_ZONE_TABLES) {
    const r = await pool.query(`SELECT id, name, zone, client_id, next_service_due, eest_device_id FROM ${t} WHERE next_service_due IS NOT NULL AND next_service_due <= $1::date AND client_id IS NOT NULL`, [until]);
    for (const a of r.rows) rows.push({ ...a, type: t });
  }
  const zones = (await pool.query('SELECT id, client_id, name FROM zones')).rows;
  const names = Object.fromEntries((await pool.query('SELECT id, name FROM clients')).rows.map(c => [c.id, c.name]));
  const byClient = new Map();
  for (const a of rows) {
    if (!byClient.has(a.client_id)) byClient.set(a.client_id, new Map());
    const zmap = byClient.get(a.client_id), key = (a.zone || '').trim();
    if (!zmap.has(key)) {
      const z = zones.find(x => x.client_id === a.client_id && x.name === key);
      zmap.set(key, { zone_id: z ? z.id : null, zone: key, assets: [] });
    }
    zmap.get(key).assets.push({ type: a.type, id: a.id, name: a.name || '', next_service_due: exportDate(a.next_service_due) || null, eest_device_id: a.eest_device_id || null });
  }
  return { window_days: SERVICE_DUE_WINDOW_DAYS, clients: [...byClient.entries()].map(([id, zmap]) => ({ cams_client_id: id, name: names[id] || '', zones: [...zmap.values()] })) };
}

EEST_SENDERS['service-due'] = async function () {
  const body = await serviceDuePayload();
  if (!body.clients.length) return;
  const r = await callEest('POST', '/service-due', body);
  await logActivity(1, 'CAMS', 'Updated', `Service due list sent to Operations Center: ${r.tasksCreated || 0} visit${r.tasksCreated === 1 ? '' : 's'} booked, ${r.devicesAdded || 0} device${r.devicesAdded === 1 ? '' : 's'} added, ${r.leads || 0} SLA lead${r.leads === 1 ? '' : 's'}`);
};

// Once per Jamaica day (checked hourly, so a missed run catches up).
async function queueServiceDueIfNeeded() {
  if (!dbConnected || !eestBase() || !eestKey()) return;
  try {
    const today = jamaicaToday();
    if ((await pool.query(`SELECT 1 FROM eest_outbox WHERE kind = 'service-due' AND ref = $1 LIMIT 1`, [today])).rowCount) return;
    queueEest('service-due', today);
  } catch (err) { console.error('Could not queue the service due list for EEST:', err.message); }
}
setInterval(queueServiceDueIfNeeded, 60 * 60 * 1000);

// ---- Expiring warranties and MSAs → renewal leads (INT-4) ----
// Once a day CAMS sends EEST every warranty (door controller, reader and lock
// separately) and software MSA expiring in the next 90 days, grouped by
// client. EEST keeps one renewal lead per client per quarter. The expiry
// reminder emails are unchanged.
const RENEWAL_WINDOW_DAYS = 90;

async function renewalsPayload() {
  const today = jamaicaToday();
  const { items } = await loadExpiryItems(today);
  const byClient = new Map();
  for (const i of items) {
    if (!i.client_id || i.days_left < 0 || i.days_left > RENEWAL_WINDOW_DAYS) continue;
    if (!byClient.has(i.client_id)) byClient.set(i.client_id, { cams_client_id: i.client_id, name: i.client_name, items: [] });
    byClient.get(i.client_id).items.push({ key: `${i.asset_table}:${i.asset_id}:${i.kind}`, name: i.name, type: i.type, label: i.label, site: i.site || '', expiry_date: i.expiry_date });
  }
  return { window_days: RENEWAL_WINDOW_DAYS, clients: [...byClient.values()] };
}

EEST_SENDERS['renewals'] = async function () {
  const body = await renewalsPayload();
  if (!body.clients.length) return;
  const r = await callEest('POST', '/renewals', body);
  if (r.leadsCreated || r.itemsAdded) await logActivity(1, 'CAMS', 'Updated', `Expiring warranties and MSAs sent to Operations Center: ${r.leadsCreated || 0} renewal lead${r.leadsCreated === 1 ? '' : 's'} created, ${r.itemsAdded || 0} item${r.itemsAdded === 1 ? '' : 's'} added`);
};

// Once per Jamaica day, like the service due list.
async function queueRenewalsIfNeeded() {
  if (!dbConnected || !eestBase() || !eestKey()) return;
  try {
    const today = jamaicaToday();
    if ((await pool.query(`SELECT 1 FROM eest_outbox WHERE kind = 'renewals' AND ref = $1 LIMIT 1`, [today])).rowCount) return;
    queueEest('renewals', today);
  } catch (err) { console.error('Could not queue the renewals list for EEST:', err.message); }
}
setInterval(queueRenewalsIfNeeded, 60 * 60 * 1000);

// POST { items: [{ type, id }], task_id, by } — devices ticked off on an EEST
// maintenance visit: Next Service Due = today + the client's maintenance
// interval (3 months, or its SLA's).
app.post('/api/integrations/eest/assets/serviced', eestAuth, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const items = Array.isArray(req.body.items) ? req.body.items.slice(0, 500) : [];
  const taskId = String(req.body.task_id || '').slice(0, 60);
  const by = String(req.body.by || '').replace(/[\r\n]/g, ' ').trim().slice(0, 80) || 'Operations Center';
  if (!items.length) return res.status(400).json({ error: 'items is required' });
  try {
    let updated = 0, missing = 0;
    for (const it of items) {
      if (!EEST_ZONE_TABLES.includes(it && it.type) || !/^\d+$/.test(String(it.id))) { missing++; continue; }
      const r = await pool.query(`UPDATE ${it.type} SET next_service_due = ($1::date + make_interval(months => ${slaMonthsSql(`${it.type}.client_id`)}))::date, updated_at = CURRENT_TIMESTAMP WHERE id = $2 RETURNING name, client_id`, [jamaicaToday(), it.id]);
      if (!r.rowCount) { missing++; continue; }
      updated++;
      await logActivity(r.rows[0].client_id, req.user.username, 'Updated', `${r.rows[0].name}: Serviced (Operations Center task ${taskId}) by ${by}`);
    }
    if (!updated && missing) return res.status(404).json({ error: 'Asset not found', updated, missing });
    res.json({ updated, missing });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- One client portal: EEST projects in CAMS (INT-5) ----
// Client logins (client_admin, client_user) see their client's EEST projects
// through these routes. CAMS's server calls EEST with the shared key after
// checking the user belongs to the linked client. EEST never sends prices,
// costs, suppliers, PO numbers or tracking. A client_user sees projects at
// their zones and client-wide ones (no site). The project list is cached for a
// minute. If EEST can't be reached, available is false and the rest of CAMS
// works as normal.
const portalProjectCache = new Map(); // eest client id -> { at, data }
const PORTAL_CACHE_MS = 60 * 1000;
// "Jane Brown (jane@kftl.com)" for emails to E-Tech (FEAT-008).
function clientFrom(req) {
  return req.user.name && req.user.name !== req.user.email ? `${req.user.name} (${req.user.email})` : req.user.email;
}
function portalClientOnly(req, res) {
  if (req.user.role === 'client_admin' || req.user.role === 'client_user') return true;
  res.status(403).json({ error: 'Client logins only' });
  return false;
}
// CAMS accounts have no name of their own: the email's first part, tidied
// ("jane.doe@…" becomes "Jane Doe").
function nameFromEmail(email) {
  const local = String(email || '').split('@')[0].replace(/[._-]+/g, ' ').replace(/\d+/g, '').trim();
  return local ? local.replace(/\b\w/g, ch => ch.toUpperCase()) : String(email || '');
}
async function portalEestClient(req) {
  const c = (await pool.query('SELECT id, name, eest_client_id, portal_demo FROM clients WHERE id=$1', [req.user.client_id])).rows[0];
  return c && c.eest_client_id && eestBase() && eestKey() ? c : null;
}
// While the client's demo switch is on, EEST includes its demo projects.
const portalDemoQuery = c => (c.portal_demo ? '?demo=1' : '');
// FEAT-014: whether :id is a demo project (as the change order decision checks).
async function isDemoPortalProject(req, c) {
  if (!c.portal_demo) return false;
  return ((await portalProjects(req)).projects || []).some(p => p.id === req.params.id && p.isDemo);
}
const portalCacheKey = c => c.eest_client_id + (c.portal_demo ? '|demo' : '');
function clearPortalCache(eestClientId) {
  portalProjectCache.delete(eestClientId);
  portalProjectCache.delete(eestClientId + '|demo');
}
async function portalProjects(req, fresh) {
  const c = await portalEestClient(req);
  if (!c) return { linked: false };
  const hit = portalProjectCache.get(portalCacheKey(c));
  let data;
  if (!fresh && hit && Date.now() - hit.at < PORTAL_CACHE_MS) data = hit.data;
  else {
    try {
      data = await callEest('GET', `/client/${encodeURIComponent(c.eest_client_id)}/projects${portalDemoQuery(c)}`);
      portalProjectCache.set(portalCacheKey(c), { at: Date.now(), data });
    } catch (err) {
      console.error('EEST projects for the client portal:', err.message);
      return { linked: true, available: false };
    }
  }
  let projects = data.projects || [];
  let zones = null;
  if (req.user.role === 'client_user') {
    const allowed = await loadZoneAccess(req);
    projects = projects.filter(p => p.camsZoneId == null || allowed.has(p.camsZoneId));
    zones = req.user.zones || [];
  }
  // INT-23: each card's sites and devices delivered/arriving; a client user's only from their sites.
  const allowedZones = req.user.role === 'client_user' ? await loadZoneAccess(req) : null;
  projects = projects.map(p => {
    const { deliveryBySite, handover, ...base } = p;
    const rest = handover ? { ...base, handoverReady: handoverAllowed(req, handover, allowedZones) } : base;
    if (!allowedZones || !Array.isArray(deliveryBySite)) return rest;
    const mine = deliveryBySite.filter(s => s.camsZoneId != null && allowedZones.has(s.camsZoneId));
    return { ...rest, sites: mine.map(s => s.name), delivery: sumDelivery(mine) };
  });
  const ids = new Set(projects.map(p => p.id));
  const answers = await attentionAnswers(req.user.client_id);
  return {
    linked: true, available: true, projects,
    attention: (data.attention || []).filter(a => ids.has(a.projectId)),
    arrivals: (data.arrivals || []).filter(a => ids.has(a.projectId)),
    visits: (data.visits || []).filter(v => !zones || zones.includes(v.site)).map(v => ({ ...v, answer: answers.get(`visit|${v.id}|${v.dueDate}`) || null })),
    installs: (data.installs || []).filter(i => ids.has(i.projectId)).map(i => ({ ...i, answer: answers.get(`access|${i.projectId}|${i.startDate}`) || i.answer || null })),
    // INT-13: what E-Tech needs from the client; a client user sees their sites' and project-wide ones.
    needs: (data.needs || []).filter(n => ids.has(n.projectId) && (req.user.role !== 'client_user' || n.camsZoneId == null || zoneAllowed(req, n.camsZoneId))),
  };
}
// INT-23: devices delivered and arriving, added up over some sites (or devices).
const CLIENT_STEPS = ['ordered', 'shipped', 'arrived_jamaica', 'received', 'on_site'];
function sumDelivery(parts) {
  const out = { total: 0, delivered: 0, byStage: Object.fromEntries(CLIENT_STEPS.map(s => [s, 0])), arriving: [], onOrder: 0 };
  const dates = new Map();
  for (const p of parts) {
    out.total += p.total || 0; out.delivered += p.delivered || 0; out.onOrder += p.onOrder || 0;
    for (const s of CLIENT_STEPS) out.byStage[s] += (p.byStage && p.byStage[s]) || 0;
    for (const a of p.arriving || []) dates.set(a.date, (dates.get(a.date) || 0) + a.count);
  }
  out.arriving = [...dates.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([date, count]) => ({ date, count }));
  return out;
}
function deliveryFromAssets(assets) {
  return sumDelivery(assets.map(a => {
    const delivered = a.status === 'delivered' || a.status === 'installed' || a.status === 'in_cams';
    return { total: 1, delivered: delivered ? 1 : 0, byStage: a.orderStep ? { [a.orderStep]: 1 } : {}, arriving: a.arrives ? [{ date: a.arrives, count: 1 }] : [], onOrder: !delivered && !a.arrives && a.orderStep ? 1 : 0 };
  }));
}

// A client user's sites (user_zone_access), kept on the request once read.
async function loadZoneAccess(req) {
  if (req.user.role !== 'client_user') return null;
  if (!req._zoneAccess) req._zoneAccess = new Set((await pool.query('SELECT zone_id FROM user_zone_access WHERE user_id=$1', [req.user.id])).rows.map(r => r.zone_id));
  return req._zoneAccess;
}
function zoneAllowed(req, zoneId) { return !!req._zoneAccess && req._zoneAccess.has(zoneId); }
// The client's latest answer to each visit and site access item (FEAT-006).
async function attentionAnswers(clientId) {
  const m = new Map();
  if (!clientId) return m;
  const rows = (await pool.query(`SELECT kind, item_key, detail, created_at FROM client_attention_actions WHERE client_id=$1 AND kind IN ('visit','access') ORDER BY id`, [clientId])).rows;
  for (const r of rows) m.set(`${r.kind}|${r.item_key}`, { status: r.detail.status, date: r.detail.date || null, at: r.created_at });
  return m;
}
// The linked client, once the project is one this user can see (else answered).
async function portalProjectFor(req, res) {
  const list = await portalProjects(req);
  if (!list.linked) { res.status(404).json({ error: 'Project not found' }); return null; }
  if (!list.available) { res.status(503).json({ error: 'Project updates are unavailable right now' }); return null; }
  if (!list.projects.some(p => p.id === req.params.id)) { res.status(404).json({ error: 'Project not found' }); return null; }
  return portalEestClient(req);
}
function portalEestError(res, err) {
  if (err instanceof EestCallError) return res.status(err.permanent ? 400 : 503).json({ error: err.permanent ? err.message : 'Project updates are unavailable right now' });
  res.status(500).json({ error: err.message });
}

// INT-11: the client's equipment orders, for the Procurement widget and its modal on the client
// dashboard. EEST sends only allowed fields (no money, files, supplier, PO number or tracking). A
// client_user sees only items going to their sites (an item with no site is client-admin only); the
// counts are worked out here from what the user can see.
const CLIENT_PO_STEPS = [['ordered', 'Ordered'], ['shipped', 'Shipped'], ['arrived_jamaica', 'In Jamaica'], ['received', 'Received'], ['on_site', 'On site']];
app.get('/api/client-portal/procurement', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.json({ linked: false });
  try {
    const c = await portalEestClient(req);
    if (!c) return res.json({ linked: false });
    let data;
    try { data = await callEest('GET', `/client/${encodeURIComponent(c.eest_client_id)}/procurement${portalDemoQuery(c)}`); }
    catch (err) { console.error('EEST orders for the client portal:', err.message); return res.json({ linked: true, available: false }); }
    let orders = Array.isArray(data.orders) ? data.orders : [];
    if (req.user.role !== 'client_admin') {
      const allowed = new Set((await pool.query('SELECT zone_id FROM user_zone_access WHERE user_id=$1', [req.user.id])).rows.map(r => r.zone_id));
      orders = orders.map(o => ({ ...o, items: (o.items || []).map(i => ({ ...i, places: (i.places || []).filter(p => p.camsZoneId != null && allowed.has(p.camsZoneId)) })).filter(i => i.places.length) }))
        .filter(o => o.items.length);
    }
    orders = orders.map(o => ({ ...o, items: (o.items || []).map(i => ({ ...i, places: (i.places || []).map(p => ({ site: p.site || null, location: p.location || null, ...(p.camsAsset ? { camsAsset: p.camsAsset } : {}) })) })) }));
    const today = /^\d{4}-\d{2}-\d{2}$/.test(data.today || '') ? data.today : new Date().toISOString().slice(0, 10);
    const weekEnd = new Date(Date.parse(today + 'T12:00:00Z') + 7 * 864e5).toISOString().slice(0, 10);
    const coming = orders.filter(o => o.stage !== 'received' && o.stage !== 'on_site' && o.expectedArrival && o.expectedArrival >= today);
    res.json({
      linked: true, available: true, today, orders,
      summary: {
        orders: orders.length,
        stages: CLIENT_PO_STEPS.map(([stage, label]) => ({ stage, label, count: orders.filter(o => o.stage === stage).length })),
        nextArrival: coming.map(o => o.expectedArrival).sort()[0] || null,
        arrivingThisWeek: coming.filter(o => o.expectedArrival <= weekEnd).length,
      },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/client-portal/projects', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.json({ linked: false });
  try { res.json(await portalProjects(req, req.query.fresh === '1')); } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/client-portal/projects/:id', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const c = await portalProjectFor(req, res);
    if (!c) return;
    const p = await callEest('GET', `/client/${encodeURIComponent(c.eest_client_id)}/projects/${encodeURIComponent(req.params.id)}${portalDemoQuery(c)}`);
    // INT-13: a client user sees only their sites: devices, site progress, requests and orders there
    // (an order item going nowhere in particular is for client admins, as on the dashboard).
    const allowed = await loadZoneAccess(req);
    if (allowed) {
      const ok = z => z != null && allowed.has(z);
      p.assets = (p.assets || []).filter(a => ok(a.camsZoneId));
      p.sites = (p.sites || []).filter(x => ok(x.camsZoneId));
      p.constraints = (p.constraints || []).filter(k => k.camsZoneId == null || ok(k.camsZoneId));
      const keptNeeds = new Set(p.constraints.map(k => k.id));
      p.next = (p.next || []).filter(n => !n.constraintId || keptNeeds.has(n.constraintId));
      // INT-23: delivery figures and arrivals from their sites' devices only.
      p.delivery = deliveryFromAssets(p.assets);
      p.siteNames = p.sites.map(x => x.name);
      p.comingUp = (p.comingUp || []).filter(n => n.kind !== 'devices' && (!n.constraintId || keptNeeds.has(n.constraintId)))
        .concat(p.delivery.arriving.map(a => ({ date: a.date, kind: 'devices', title: 'Devices arrive', detail: a.count + ' device' + (a.count === 1 ? '' : 's') })))
        .sort((a, b) => a.date.localeCompare(b.date)).slice(0, 6);
      p.orders = (p.orders || []).map(o => ({ ...o, items: (o.items || []).map(i => ({ ...i, places: (i.places || []).filter(pl => ok(pl.camsZoneId)) })).filter(i => i.places.length) })).filter(o => o.items.length);
      if (p.progress) {
        const names = new Set(p.sites.map(x => x.name));
        p.progress = { ...p.progress, areas: (p.progress.areas || []).filter(a => names.has(a.name)) };
      }
    }
    p.orders = (p.orders || []).map(o => ({ ...o, items: (o.items || []).map(i => ({ ...i, places: (i.places || []).map(pl => ({ site: pl.site || null, location: pl.location || null, ...(pl.camsAsset ? { camsAsset: pl.camsAsset } : {}) })) })) }));
    // INT-14: the Handover Pack covers every site of the project, so a client user gets it only when
    // all of those sites are theirs.
    if (p.handover) {
      const h = p.handover;
      // INT-19: its PDFs (Project overview and one per system) to download one by one, or all as a ZIP.
      const files = (Array.isArray(h.files) ? h.files : []).filter(f => f && typeof f.key === 'string').map(f => ({ key: f.key, title: String(f.title || ''), pages: Number(f.pages) || 0, bytes: Number(f.bytes) || 0 }));
      p.handover = handoverAllowed(req, h, allowed) ? { builtAt: h.builtAt, updated: !!h.updated, pages: h.pages, pdfBytes: h.pdfBytes, zipBytes: h.zipBytes, files } : undefined;
      if (!p.handover) delete p.handover;
    }
    res.json({ ...p, can_decide: req.user.role === 'client_admin' });
  } catch (err) { portalEestError(res, err); }
});

// POST { decision: approve|decline, signerName, signature, note, title } —
// client admins only. EEST records it as its own portal does, as
// "<name> (via CAMS)".
// INT-13: the client marks something E-Tech needs from them as arranged (note, date, a file), or
// asks a question about it. Both go to Operations Center; staff resolve it there.
async function portalConstraintFor(req, res) {
  const c = await portalProjectFor(req, res);
  if (!c) return null;
  const list = await portalProjects(req);
  const k = (list.needs || []).find(n => String(n.id) === String(req.params.cid) && String(n.projectId) === String(req.params.id));
  if (!k) { res.status(404).json({ error: "This request isn't open any more" }); return null; }
  return { c, k };
}
app.post('/api/client-portal/projects/:id/constraints/:cid/arranged', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const b = req.body || {};
  if (b.date != null && b.date !== '' && !/^\d{4}-\d{2}-\d{2}$/.test(String(b.date))) return res.status(400).json({ error: 'Pick a valid date' });
  let attachment;
  if (b.attachment) {
    const a = b.attachment;
    if (typeof a.filename !== 'string' || typeof a.data !== 'string' || !a.filename.trim()) return res.status(400).json({ error: 'The attached file could not be read' });
    if (Math.floor(a.data.length * 3 / 4) > 7 * 1024 * 1024) return res.status(413).json({ error: 'The attached file is too large (7 MB at most)' });
    attachment = { filename: a.filename.slice(0, 200), data: a.data, mimetype: typeof a.mimetype === 'string' ? a.mimetype.slice(0, 120) : '' };
  }
  try {
    const found = await portalConstraintFor(req, res);
    if (!found) return;
    const { c, k } = found;
    await callEest('POST', `/client/${encodeURIComponent(c.eest_client_id)}/projects/${encodeURIComponent(req.params.id)}/constraints/${encodeURIComponent(req.params.cid)}/arranged${portalDemoQuery(c)}`,
      { note: typeof b.note === 'string' ? b.note.slice(0, 2000) : '', date: b.date || null, attachment, user: { name: req.user.name || nameFromEmail(req.user.email), email: req.user.email } });
    clearPortalCache(c.eest_client_id);
    await logActivity(req.user.client_id, req.user.name || req.user.email, 'Updated', `Marked arranged: ${String(k.title).slice(0, 200)} (Operations Center project)`);
    res.json({ success: true });
  } catch (err) { portalEestError(res, err); }
});
app.post('/api/client-portal/projects/:id/constraints/:cid/question', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const question = typeof req.body?.question === 'string' ? req.body.question.trim().slice(0, 2000) : '';
  if (!question) return res.status(400).json({ error: 'Type your question' });
  try {
    const found = await portalConstraintFor(req, res);
    if (!found) return;
    const { c, k } = found;
    await callEest('POST', `/client/${encodeURIComponent(c.eest_client_id)}/projects/${encodeURIComponent(req.params.id)}/constraints/${encodeURIComponent(req.params.cid)}/question${portalDemoQuery(c)}`,
      { question, user: { name: req.user.name || nameFromEmail(req.user.email), email: req.user.email } });
    await logActivity(req.user.client_id, req.user.name || req.user.email, 'Updated', `Asked E-Tech about: ${String(k.title).slice(0, 200)}`);
    res.json({ success: true });
  } catch (err) { portalEestError(res, err); }
});

app.post('/api/client-portal/projects/:id/change-orders/:coId/decision', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Only client admins can approve or decline change orders' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const b = req.body || {};
  if (b.decision !== 'approve' && b.decision !== 'decline') return res.status(400).json({ error: 'decision must be approve or decline' });
  // EEST-020: the amount the client was shown (null when none) and an optional file, both checked again by EEST.
  const costSeen = typeof b.costSeen === 'number' && isFinite(b.costSeen) ? b.costSeen : null;
  let attachment;
  if (b.attachment) {
    const a = b.attachment;
    if (typeof a.filename !== 'string' || typeof a.data !== 'string' || !a.filename.trim()) return res.status(400).json({ error: 'The attached file could not be read' });
    if (Math.floor(a.data.length * 3 / 4) > 7 * 1024 * 1024) return res.status(413).json({ error: 'The attached file is too large (7 MB at most)' });
    attachment = { filename: a.filename.slice(0, 200), data: a.data, mimetype: typeof a.mimetype === 'string' ? a.mimetype.slice(0, 120) : '' };
  }
  try {
    const c = await portalProjectFor(req, res);
    if (!c) return;
    const demoProject = c.portal_demo && ((await portalProjects(req)).projects || []).some(p => p.id === req.params.id && p.isDemo);
    await callEest('POST', `/client/${encodeURIComponent(c.eest_client_id)}/projects/${encodeURIComponent(req.params.id)}/change-orders/${encodeURIComponent(req.params.coId)}/decision${portalDemoQuery(c)}`,
      { decision: b.decision, signerName: b.signerName, signature: b.signature, note: b.note, costSeen, attachment, user: { name: req.user.name || nameFromEmail(req.user.email), email: req.user.email } });
    clearPortalCache(c.eest_client_id);
    // Nothing is logged for a demo project.
    if (!demoProject) await logActivity(req.user.client_id, req.user.name || req.user.email, 'Updated', `Change order ${b.decision === 'approve' ? 'approved' : 'declined'}${b.title ? ': ' + String(b.title).slice(0, 200) : ''} (Operations Center project)`);
    res.json({ success: true });
  } catch (err) { portalEestError(res, err); }
});

// INT-14: may this user download the project's Handover Pack? Client admins yes; a client user only
// when every site in it is one of theirs.
function handoverAllowed(req, h, allowed) {
  if (req.user.role === 'client_admin') return true;
  const zones = Array.isArray(h && h.camsZoneIds) ? h.camsZoneIds : [];
  return !!allowed && !!h.allSitesLinked && zones.length > 0 && zones.every(z => allowed.has(z));
}
// One of the Handover Pack's PDFs (?file=<key>: the Project overview when none, or a system's; INT-19)
// or the ZIP of them all: EEST's short-lived signed link, saved under the file's name.
app.get('/api/client-portal/projects/:id/handover/:kind', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (req.params.kind !== 'pdf' && req.params.kind !== 'zip') return res.status(404).json({ error: 'Not found' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const c = await portalProjectFor(req, res);
    if (!c) return;
    const fileKey = req.params.kind === 'pdf' && typeof req.query.file === 'string' && /^[a-z]{1,20}$/.test(req.query.file) ? req.query.file : '';
    const dq = portalDemoQuery(c);
    const d = await callEest('GET', `/client/${encodeURIComponent(c.eest_client_id)}/projects/${encodeURIComponent(req.params.id)}/handover/${req.params.kind}${dq}${fileKey ? (dq ? '&' : '?') + 'file=' + fileKey : ''}`);
    if (!handoverAllowed(req, d, await loadZoneAccess(req))) return res.status(403).json({ error: 'The handover pack covers sites you don\'t have access to. Ask your organisation\'s CAMS admin for it.' });
    const url = d.url && String(d.url).startsWith('/') ? eestBase() + d.url : d.url;
    // FEAT-014 (nothing is logged for a demo project).
    if (!(await isDemoPortalProject(req, c))) await logActivity(req.user.client_id, req.user.email, 'Download', `Downloaded the handover pack (${req.params.kind === 'pdf' ? 'PDF' : 'all, ZIP'})${d.filename ? ': ' + String(d.filename).slice(0, 200) : ''}`);
    res.json({ url, filename: d.filename });
  } catch (err) { portalEestError(res, err); }
});

// FEAT-020: the items this user hid, as { key: version }; POST { key, version } hides one.
app.get('/api/client-portal/dismissed', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.json({});
  try {
    const rows = (await pool.query('SELECT item_key, version FROM portal_dismissals WHERE user_id=$1', [req.user.id])).rows;
    res.json(Object.fromEntries(rows.map(r => [r.item_key, r.version])));
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.post('/api/client-portal/dismissed', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const b = req.body || {};
  const key = typeof b.key === 'string' ? b.key.trim() : '', version = typeof b.version === 'string' ? b.version.slice(0, 200) : '';
  if (!/^(co|need|sr|visit|access|quote|maint):.{1,200}$/.test(key)) return res.status(400).json({ error: 'Unknown item' });
  try {
    await pool.query(`INSERT INTO portal_dismissals (user_id, item_key, version) VALUES ($1, $2, $3)
      ON CONFLICT (user_id, item_key) DO UPDATE SET version = EXCLUDED.version, dismissed_at = CURRENT_TIMESTAMP`, [req.user.id, key, version]);
    res.json({ ok: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// A shared project document: EEST's short-lived signed link.
app.get('/api/client-portal/projects/:id/documents/:docId', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const c = await portalProjectFor(req, res);
    if (!c) return;
    const d = await callEest('GET', `/client/${encodeURIComponent(c.eest_client_id)}/projects/${encodeURIComponent(req.params.id)}/documents/${encodeURIComponent(req.params.docId)}${portalDemoQuery(c)}`);
    const url = d.url && String(d.url).startsWith('/') ? eestBase() + d.url : d.url;
    // FEAT-014 (nothing is logged for a demo project).
    if (!(await isDemoPortalProject(req, c))) await logActivity(req.user.client_id, req.user.email, 'Download', `Downloaded the project document ${String(d.filename || 'file').slice(0, 200)}`);
    res.json({ url, filename: d.filename });
  } catch (err) { portalEestError(res, err); }
});

// The client dashboard's own CAMS figures: sites, warranties and MSAs
// expiring in 90 days (grouped for Coming up) and the next service due.
app.get('/api/client-portal/overview', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.json(null);
  try {
    const clientId = req.user.client_id;
    const client = (await pool.query('SELECT name FROM clients WHERE id=$1', [clientId])).rows[0] || {};
    const zones = filterByZoneAccess((await pool.query('SELECT name AS zone FROM zones WHERE client_id=$1', [clientId])).rows, req);
    const { items } = await loadExpiryItems(jamaicaToday());
    const expiring = filterByZoneAccess(items.filter(i => i.client_id === clientId && i.days_left >= 0 && i.days_left <= 90).map(i => ({ ...i, zone: i.site })), req);
    const groups = new Map();
    for (const i of expiring) {
      const k = [i.type, i.label, i.site, i.expiry_date].join('|');
      if (!groups.has(k)) groups.set(k, { type: i.type, label: i.label, site: i.site || '', date: i.expiry_date, count: 0 });
      groups.get(k).count++;
    }
    const union = SERVICE_DUE_TABLES.map(t => `SELECT zone::text AS zone, next_service_due FROM ${t} WHERE client_id = $1 AND next_service_due IS NOT NULL`).join(' UNION ALL ');
    const due = filterByZoneAccess((await pool.query(`SELECT zone, next_service_due FROM (${union}) s ORDER BY next_service_due`, [clientId])).rows, req)[0];
    const renewals = await attentionRenewals(req, items);
    res.json({
      client_name: client.name || '', sites: zones.length, first_name: req.user.first_name || nameFromEmail(req.user.email).split(' ')[0],
      expiring: { warranties: expiring.filter(i => i.label !== 'MSA expires').length, msas: expiring.filter(i => i.label === 'MSA expires').length, groups: [...groups.values()].sort((a, b) => a.date.localeCompare(b.date)).slice(0, 20) },
      next_service_due: due ? { date: exportDate(due.next_service_due), zone: due.zone || '' } : null,
      // Needs your attention (FEAT-006): renewals to quote and overdue maintenance to book.
      attention: {
        can_quote: req.user.role === 'client_admin',
        renewals: renewals.map(g => ({ key: g.key, type: g.type, label: g.label, site: g.site, date: g.date, count: g.open || g.count, quote_requested: g.open ? null : g.requested_at })),
        overdue: (await attentionOverdue(req)).map(g => ({ site: g.site, count: g.count, devices: g.devices.slice(0, 5), requested: g.requested })),
      },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Needs your attention: the client's actions (FEAT-006) ----
// Each answer is recorded here (so the item clears straight away), logged in
// the activity log and sent to EEST through the outbox (kind 'attention').
// Client admins can act on every item; client users on visits, site access
// and maintenance bookings at their own sites. Renewal quotes are for client
// admins. Nothing here shows prices.
const ATTENTION_RENEWAL_DAYS = 30;
const QUOTE_REQUESTED_SHOWN_DAYS = 14;
const attentionNote = v => (typeof v === 'string' ? v.replace(/\r\n?/g, '\n').trim().slice(0, 1000) : '');
const isIsoDay = v => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v));
function attentionDay(iso) {
  const [y, m, dd] = String(iso).split('-').map(Number);
  return new Date(Date.UTC(y, m - 1, dd, 12)).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
}
async function recordAttention(req, kind, key, detail) {
  const r = await pool.query(`INSERT INTO client_attention_actions (client_id, kind, item_key, detail, user_email) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
    [req.user.client_id, kind, key, JSON.stringify(detail), req.user.email]);
  return r.rows[0].id;
}
async function emailSupportAbout(subject, heading, rows) {
  const token = await getValidGraphToken();
  if (!token) return console.error(`Cannot send "${subject}" — no Graph token available for the shared mailbox`);
  await sendEmailNotification(ADMIN_EMAIL, subject, srClientEmailHtml(heading, rows), `Bearer ${token}`);
}

// Warranties and MSAs expiring within 30 days, grouped by type, site and
// date. A group is shown while any of its items hasn't had a quote
// requested, then as "Quote requested" for 14 days.
async function attentionRenewals(req, items) {
  const clientId = req.user.client_id;
  const soon = filterByZoneAccess(items.filter(i => i.client_id === clientId && i.days_left >= 0 && i.days_left <= ATTENTION_RENEWAL_DAYS).map(i => ({ ...i, zone: i.site })), req);
  const asked = new Map();
  for (const r of (await pool.query(`SELECT detail, created_at FROM client_attention_actions WHERE client_id=$1 AND kind='quote'`, [clientId])).rows) {
    for (const it of (r.detail.items || [])) {
      const k = `${it.key}|${it.expiry_date}`;
      if (!asked.has(k) || asked.get(k) < r.created_at) asked.set(k, r.created_at);
    }
  }
  const groups = new Map();
  for (const i of soon) {
    const key = [i.type, i.label, i.site || '', i.expiry_date].join('|');
    if (!groups.has(key)) groups.set(key, { key, type: i.type, label: i.label, site: i.site || '', date: i.expiry_date, count: 0, open: 0, items: [], requested_at: null });
    const g = groups.get(key);
    const item = { key: `${i.asset_table}:${i.asset_id}:${i.kind}`, name: i.name, type: i.type, label: i.label, site: i.site || '', expiry_date: i.expiry_date };
    const at = asked.get(`${item.key}|${item.expiry_date}`);
    g.count++;
    if (at) { if (!g.requested_at || at > g.requested_at) g.requested_at = at; } else { g.open++; g.items.push(item); }
  }
  const shownFrom = Date.now() - QUOTE_REQUESTED_SHOWN_DAYS * 86400000;
  return [...groups.values()]
    .filter(g => g.open > 0 || (g.requested_at && new Date(g.requested_at).getTime() > shownFrom))
    .sort((a, b) => a.date.localeCompare(b.date));
}

// Devices past their Next Service Due, by zone, for clients without a running
// Maintenance SLA (under an SLA, E-Tech books the visits). A zone with an open
// "Maintenance visit requested" SR shows as Visit requested.
async function attentionOverdue(req) {
  const clientId = req.user.client_id;
  const today = jamaicaToday();
  const c = (await pool.query(`SELECT (maintenance_sla AND (sla_end IS NULL OR sla_end >= $2::date)) AS sla FROM clients WHERE id=$1`, [clientId, today])).rows[0];
  if (!c || c.sla) return [];
  const union = SERVICE_DUE_TABLES.map(t => `SELECT zone::text AS zone, name::text AS name FROM ${t} WHERE client_id = $1 AND next_service_due < $2::date`).join(' UNION ALL ');
  const rows = filterByZoneAccess((await pool.query(`SELECT zone, name FROM (${union}) s ORDER BY zone, name`, [clientId, today])).rows, req);
  const open = new Map();
  const asked = (await pool.query(
    `SELECT a.item_key, a.created_at, s.sr_id, s.status FROM client_attention_actions a LEFT JOIN service_requests s ON s.id = (a.detail->>'sr')::int
     WHERE a.client_id=$1 AND a.kind='maintenance' ORDER BY a.id`, [clientId])).rows;
  for (const r of asked) if (r.sr_id && !['Resolved', 'Retracted'].includes(r.status)) open.set(r.item_key, { sr_id: r.sr_id, at: r.created_at });
  const groups = new Map();
  for (const r of rows) {
    const site = r.zone || '';
    if (!groups.has(site)) groups.set(site, { site, count: 0, devices: [], requested: open.get(site) || null });
    const g = groups.get(site);
    g.count++;
    g.devices.push(r.name || 'Device');
  }
  return [...groups.values()];
}

// The visit or install this user can see, from the EEST projects list.
async function attentionProjectsFor(req, res) {
  const list = await portalProjects(req);
  if (!list.linked) { res.status(404).json({ error: 'Not found' }); return null; }
  if (!list.available) { res.status(503).json({ error: 'Project updates are unavailable right now' }); return null; }
  return list;
}

// POST { answer: confirm|suggest, date (suggest), note } — a booked maintenance visit.
app.post('/api/client-portal/visits/:taskId/answer', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const answer = req.body?.answer, note = attentionNote(req.body?.note), date = req.body?.date;
  if (answer !== 'confirm' && answer !== 'suggest') return res.status(400).json({ error: 'answer must be confirm or suggest' });
  if (answer === 'suggest' && (!isIsoDay(date) || date < jamaicaToday())) return res.status(400).json({ error: "Pick the date you'd like instead (today or later)" });
  try {
    const list = await attentionProjectsFor(req, res);
    if (!list) return;
    const v = list.visits.find(x => String(x.id) === String(req.params.taskId));
    if (!v || !v.dueDate || v.dueDate < jamaicaToday()) return res.status(404).json({ error: 'Maintenance visit not found' });
    if (v.answer && v.answer.status === 'confirmed') return res.status(409).json({ error: 'This visit is already confirmed' });
    const status = answer === 'confirm' ? 'confirmed' : 'suggested';
    const id = await recordAttention(req, 'visit', `${v.id}|${v.dueDate}`, { status, date: answer === 'suggest' ? date : null, note, taskId: v.id, site: v.site, dueDate: v.dueDate });
    queueEest('attention', id);
    const what = status === 'confirmed' ? `Maintenance visit at ${v.site} on ${attentionDay(v.dueDate)} confirmed` : `Maintenance visit at ${v.site} on ${attentionDay(v.dueDate)}: asked to move it to ${attentionDay(date)}`;
    await logActivity(req.user.client_id, req.user.email, 'Updated', what + (note ? ` (${note.slice(0, 200)})` : ''));
    res.json({ success: true, answer: { status, date: answer === 'suggest' ? date : null } });
    emailSupportAbout(`[CAMS] ${status === 'confirmed' ? 'Visit confirmed' : 'New date requested'}: ${v.site} · ${attentionDay(v.dueDate)}`,
      status === 'confirmed' ? 'Maintenance visit confirmed' : 'Client asked to move a maintenance visit',
      [['Site', v.site], ['Booked for', attentionDay(v.dueDate)], ...(status === 'suggested' ? [['Suggested date', attentionDay(date)]] : []), ['Note', note], ['From', clientFrom(req)]])
      .catch(err => console.error('Visit answer email failed:', err.message));
  } catch (err) { portalEestError(res, err); }
});

// POST { answer: confirm|problem, note } — site access for an installation starting within 7 days.
app.post('/api/client-portal/projects/:id/site-access', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const answer = req.body?.answer, note = attentionNote(req.body?.note);
  if (answer !== 'confirm' && answer !== 'problem') return res.status(400).json({ error: 'answer must be confirm or problem' });
  if (answer === 'problem' && !note) return res.status(400).json({ error: 'Tell us what the problem is' });
  try {
    const list = await attentionProjectsFor(req, res);
    if (!list) return;
    const inst = list.installs.find(x => String(x.projectId) === String(req.params.id));
    if (!inst) return res.status(404).json({ error: 'Installation not found' });
    if (inst.answer) return res.status(409).json({ error: 'You have already answered this' });
    const status = answer === 'confirm' ? 'confirmed' : 'problem';
    const id = await recordAttention(req, 'access', `${inst.projectId}|${inst.startDate}`, { status, note, projectId: inst.projectId, projectName: inst.projectName, site: inst.site, startDate: inst.startDate });
    queueEest('attention', id);
    await logActivity(req.user.client_id, req.user.email, 'Updated', `Site access for the installation at ${inst.site || inst.projectName} starting ${attentionDay(inst.startDate)}: ${status === 'confirmed' ? 'confirmed' : 'problem reported'}` + (note ? ` (${note.slice(0, 200)})` : ''));
    res.json({ success: true, answer: { status } });
  } catch (err) { portalEestError(res, err); }
});

// POST { key } — ask for a quote on an expiring group (client admins).
app.post('/api/client-portal/renewals/quote', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Only client admins can request quotes' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const { items } = await loadExpiryItems(jamaicaToday());
    const g = (await attentionRenewals(req, items)).find(x => x.key === String(req.body?.key || ''));
    if (!g) return res.status(404).json({ error: 'Nothing expiring to quote for' });
    if (!g.open) return res.status(409).json({ error: 'A quote has already been requested' });
    const id = await recordAttention(req, 'quote', g.key, { items: g.items, type: g.type, label: g.label, site: g.site, date: g.date });
    queueEest('attention', id);
    const what = `${g.items.length} ${g.label === 'MSA expires' ? (g.items.length === 1 ? 'MSA' : 'MSAs') : `${String(g.type || 'device').toLowerCase()} ${g.items.length === 1 ? 'warranty' : 'warranties'}`}${g.site ? ` at ${g.site}` : ''} expiring ${attentionDay(g.date)}`;
    await logActivity(req.user.client_id, req.user.email, 'Updated', `Renewal quote requested: ${what}`);
    res.json({ success: true });
    const client = (await pool.query('SELECT name FROM clients WHERE id=$1', [req.user.client_id])).rows[0] || {};
    emailSupportAbout(`[CAMS] Renewal quote requested: ${client.name || ''} · ${what}`, 'Client requested a renewal quote',
      [['Client', client.name], ['Expiring', what], ['Items', g.items.map(i => i.name).join(', ')], ['From', clientFrom(req)]])
      .catch(err => console.error('Quote request email failed:', err.message));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// POST { site } — book a visit for a zone's overdue devices (clients without
// a Maintenance SLA): a "Maintenance visit requested" SR listing them.
app.post('/api/client-portal/maintenance/book', authMiddleware, async (req, res) => {
  if (!portalClientOnly(req, res)) return;
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const g = (await attentionOverdue(req)).find(x => x.site === String(req.body?.site ?? ''));
    if (!g) return res.status(404).json({ error: 'No overdue devices there' });
    if (g.requested) return res.status(409).json({ error: `A visit is already requested (${g.requested.sr_id})` });
    const client = (await pool.query('SELECT id, name FROM clients WHERE id=$1', [req.user.client_id])).rows[0];
    const srId = await newSrId();
    const site = g.site || 'Unassigned';
    const body = `Requested from the CAMS client dashboard by ${clientFrom(req)}.\n\n${g.count} device${g.count === 1 ? ' is' : 's are'} past the Next Service Due date at ${site}:\n` + g.devices.map(n => `• ${n}`).join('\n');
    const sr = (await pool.query(
      `INSERT INTO service_requests (client_id,sr_id,subject,client,site,category,priority,assigned_to,body,received,created_by,related_hardware) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      [client.id, srId, 'Maintenance visit requested', client.name, g.site, 'Other', 'Medium', 'Unassigned', body, jamaicaToday(), req.user.email, '[]'])).rows[0];
    await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [sr.id, new Date().toLocaleTimeString(), `Created by ${req.user.name || req.user.email} (Book a visit)`]);
    await recordAttention(req, 'maintenance', g.site, { sr: sr.id, count: g.count });
    await logActivity(client.id, req.user.email, 'Created', `SR ${srId} created: maintenance visit requested for ${site} (${g.count} overdue device${g.count === 1 ? '' : 's'})`);
    notifyEest(sr);
    res.json({ success: true, sr_id: srId });
    emailSupportAbout(`[CAMS] New SR: ${srId} — Maintenance visit requested`, `Maintenance visit requested: ${srId}`,
      [['Client', client.name], ['Site', site], ['Overdue devices', String(g.count)], ['Devices', g.devices.join(', ')], ['From', clientFrom(req)]])
      .catch(err => console.error('Maintenance booking email failed:', err.message));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Where an asset came from in EEST, for its detail view (staff only: never
// sent to client logins).
app.get('/api/eest-source/:type/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin' && req.user.role !== 'technician') return res.status(403).json({ error: 'Staff only' });
  if (!dbConnected) return res.json(null);
  if (!EEST_ASSET_COLUMNS[req.params.type] && !EEST_ZONE_TABLES.includes(req.params.type)) return res.status(400).json({ error: 'Unknown asset type' });
  try {
    const r = (await pool.query('SELECT installed_by, installed_on, project_name, project_url, serial, firmware, removed_in_eest_at FROM eest_asset_sources WHERE asset_table=$1 AND asset_id=$2', [req.params.type, String(req.params.id)])).rows[0];
    res.json(r ? { ...r, installed_on: exportDate(r.installed_on) || null } : null);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// INSTALLATION (field app ↔ EEST)
// ============================================================
// The mobile app's Install tab, My Tasks, My stock and Device Library. Each route forwards to EEST's CAMS
// integration API (contract: "CAMS integration" in the EEST README) with the
// shared X-Integration-Key and the signed-in tech's email. The key stays on
// this server; the phone only ever talks to CAMS.
//
// Only E-Tech staff signed in with Microsoft can use it: their token carries
// their email. The shared admin/tech password logins have no email, and
// client accounts aren't staff, so both get 403.
const installPhotoUpload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 50 * 1024 * 1024, files: 1 } });

// EEST's origin. Tolerates a trailing slash or /api so either form of the URL works.
// The Operations Center (EEST) web app, for links staff follow from CAMS.
function eestAppUrl() {
  return String(process.env.EEST_APP_URL || '').trim().replace(/\/+$/, '') || eestOrigin();
}
function eestOrigin() {
  return String(process.env.EEST_API_URL || '').trim().replace(/\/+$/, '').replace(/\/api$/, '');
}

function requireInstallationAccess(req, res, next) {
  if (isClientAccount(req) || !req.user.email) {
    return res.status(403).json({ error: 'Installation jobs are only available to E-Tech staff signed in with Microsoft.' });
  }
  if (!eestOrigin() || !process.env.CAMS_INTEGRATION_KEY) {
    return res.status(503).json({ error: "The Operations Center link isn't set up on the CAMS server yet (EEST_API_URL and CAMS_INTEGRATION_KEY). Ask an admin." });
  }
  next();
}

// Photo links come back relative to EEST's origin; the phone needs them absolute.
function withEestPhotoLinks(device) {
  if (device && Array.isArray(device.photos)) {
    device.photos = device.photos.map(p => (typeof p === 'string' && p.startsWith('/') ? eestOrigin() + p : p));
  }
  // A task's attachments.
  if (device && Array.isArray(device.attachments)) {
    device.attachments.forEach(a => { if (typeof a.url === 'string' && a.url.startsWith('/')) a.url = eestOrigin() + a.url; });
  }
  return device;
}

async function forwardToEest(req, res, method, eestPath, body) {
  const headers = { 'X-Integration-Key': process.env.CAMS_INTEGRATION_KEY, 'X-User-Email': req.user.email };
  if (body !== undefined && !(body instanceof FormData)) headers['Content-Type'] = 'application/json';
  let response;
  try {
    response = await fetch(eestOrigin() + '/api/integrations/cams' + eestPath, {
      method,
      headers,
      body: body === undefined || body instanceof FormData ? body : JSON.stringify(body),
      signal: AbortSignal.timeout(60000)
    });
  } catch (err) {
    console.error(`EEST ${method} ${eestPath} failed:`, err.message);
    return res.status(502).json({ error: "Couldn't reach Operations Center. Try again in a minute." });
  }
  let data;
  try { data = JSON.parse(await response.text()); } catch (e) { data = { error: `Operations Center returned an unexpected response (${response.status})` }; }
  // A 401 from EEST means CAMS's integration key is wrong — not the tech's
  // session. Passing 401 on would sign them out of the field app, so it goes
  // back as 502 with EEST's message instead. Every other status passes through.
  if (response.status === 401) {
    console.error('EEST rejected the integration key:', data && data.error);
    return res.status(502).json({ error: 'Operations Center refused the CAMS integration key (' + ((data && data.error) || 'unauthorized') + '). Ask an admin to check CAMS_INTEGRATION_KEY.' });
  }
  if (response.ok && data) {
    if (Array.isArray(data.projects)) {
      data.projects.forEach(p => (p.zones || []).forEach(z => (z.devices || []).forEach(withEestPhotoLinks)));
    } else {
      withEestPhotoLinks(data);
    }
  }
  res.status(response.status).json(data);
}

app.get('/api/installation/jobs', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'GET', '/jobs');
});

app.patch('/api/installation/devices/:id', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'PATCH', '/devices/' + encodeURIComponent(req.params.id), req.body || {});
});

// One photo (field "file") on to EEST, in the field EEST expects.
function forwardPhotoToEest(req, res, eestPath, field) {
  installPhotoUpload.single('file')(req, res, (err) => {
    if (err) {
      const tooBig = err.code === 'LIMIT_FILE_SIZE';
      return res.status(tooBig ? 413 : 400).json({ error: tooBig ? 'Photos can be up to 50 MB' : err.message });
    }
    if (req.file && !String(req.file.mimetype).startsWith('image/')) return res.status(400).json({ error: 'Only images can be uploaded' });
    const form = new FormData();
    if (req.file) form.append(field, new Blob([req.file.buffer], { type: req.file.mimetype }), req.file.originalname || 'photo.jpg');
    forwardToEest(req, res, 'POST', eestPath, form);
  });
}

app.post('/api/installation/devices/:id/photos', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardPhotoToEest(req, res, '/devices/' + encodeURIComponent(req.params.id) + '/photos', 'file');
});

// How many installed devices each job has to send to CAMS, and sending a job's.
app.get('/api/installation/send-to-cams', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'GET', '/send-to-cams');
});
app.post('/api/installation/send-to-cams', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'POST', '/send-to-cams', { projectId: req.body && req.body.projectId });
});

// ---- My Tasks: Operations Center tasks ----
const eestTaskPath = req => '/tasks/' + encodeURIComponent(req.params.id);
app.get('/api/ops/tasks', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'GET', '/tasks');
});
app.get('/api/ops/tasks/:id', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'GET', eestTaskPath(req));
});
app.patch('/api/ops/tasks/:id', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'PATCH', eestTaskPath(req), req.body || {});
});
app.patch('/api/ops/tasks/:id/checklist/:itemId', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'PATCH', eestTaskPath(req) + '/checklist/' + encodeURIComponent(req.params.itemId), req.body || {});
});
app.post('/api/ops/tasks/:id/comments', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'POST', eestTaskPath(req) + '/comments', req.body || {});
});
app.post('/api/ops/tasks/:id/photos', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardPhotoToEest(req, res, eestTaskPath(req) + '/photos', 'files');
});

// ---- Inventory and the Device Library (read-only) ----
// ?location=vehicle (the default) | storage | all
app.get('/api/ops/stock', authMiddleware, requireInstallationAccess, (req, res) => {
  const loc = ['vehicle', 'storage', 'all'].includes(req.query.location) ? req.query.location : 'vehicle';
  forwardToEest(req, res, 'GET', '/stock?location=' + loc);
});
app.get('/api/ops/device-library', authMiddleware, requireInstallationAccess, (req, res) => {
  forwardToEest(req, res, 'GET', '/device-library');
});

// ============================================================
// SERVICE REQUESTS
// ============================================================

app.get('/api/service-requests', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    // Staff always get demo SRs (is_demo tags them); client logins only while the demo switch is on.
    const query = clientId ? `SELECT * FROM service_requests WHERE client_id=$1${isEtechStaff(req) ? '' : ' AND ' + srDemoVisible()} ORDER BY created_at DESC` : 'SELECT * FROM service_requests ORDER BY created_at DESC';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    for (const sr of result.rows) {
      const history = await pool.query('SELECT * FROM sr_history WHERE sr_id=$1 ORDER BY created_at', [sr.id]);
      sr.history = history.rows;
      if (sr.related_hardware && typeof sr.related_hardware === 'string') {
        try { sr.related_hardware = JSON.parse(sr.related_hardware); } catch (e) { sr.related_hardware = []; }
      }
      if (!sr.related_hardware) sr.related_hardware = [];
    }
    res.json(result.rows);
  } catch (err) { res.json([]); }
});

// Paged, filtered search for the dashboard's SR tab. The plain GET above is
// deliberately left alone — field-app.html and several dashboard widgets
// (urgent list, ticker, related SRs, export) rely on its full response.
const SR_STATUSES = ['Open', 'In Progress', 'On-Site Review', 'Waiting on client', 'Pending', 'Resolved', 'Retracted'];
const SR_TIME_ZONE = 'America/Jamaica';
const SR_SEARCH_COLUMNS = ['sr_id', 'subject', 'client', 'site', 'category', 'assigned_to', 'notes', 'body'];
const SR_OPEN = `COALESCE(status, '') NOT IN ('Resolved', 'Retracted')`;
// Age: open SRs count up from creation, resolved SRs show time-to-resolve,
// and anything closed without a resolved_at (old rows, retractions) has none.
const SR_AGE = `CASE WHEN status = 'Resolved' THEN resolved_at - created_at WHEN status = 'Retracted' THEN NULL ELSE CURRENT_TIMESTAMP - created_at END`;
// The only expressions ?sort= can reach — never interpolate the raw value.
const SR_SORTS = {
  created_at: 'created_at',
  sr_id: 'sr_id',
  client: 'LOWER(client)',
  site: 'LOWER(site)',
  priority: `CASE WHEN priority ILIKE '%high%' THEN 3 WHEN priority ILIKE '%medium%' THEN 2 WHEN priority ILIKE '%low%' THEN 1 END`,
  status: `array_position(ARRAY['Open','In Progress','On-Site Review','Waiting on client','Pending','Resolved','Retracted'], status)`,
  assigned_to: `LOWER(NULLIF(assigned_to, ''))`,
  age: SR_AGE,
};

function parseSrSearchDate(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const [y, m, d] = value.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d ? value : null;
}

app.get('/api/service-requests/search', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const bad = message => res.status(400).json({ error: message });
  for (const key of Object.keys(req.query)) {
    if (typeof req.query[key] !== 'string') return bad(`Query parameter "${key}" may only be given once`);
  }
  const val = key => (req.query[key] || '').trim();
  const where = [];
  const params = [];
  const add = value => { params.push(value); return '$' + params.length; };

  // Client accounts are always pinned to their own client, whatever they ask
  // for. New SRs are now stored with the correct client_id, but older
  // staff-created SRs were filed with client_id=1 (or NULL) whatever client
  // they were for, so the SR's client name has to match as well — the same
  // check the dashboard used to apply in the browser.
  const isStaff = req.user.role === 'admin' || req.user.role === 'technician';
  if (!isStaff) {
    const p = add(req.user.client_id);
    where.push(`client_id = ${p}`, `LOWER(COALESCE(client, '')) = (SELECT LOWER(name) FROM clients WHERE id = ${p})`, srDemoVisible());
  } else if (val('client_id')) {
    const clientId = Number(val('client_id'));
    if (!/^\d+$/.test(val('client_id')) || clientId < 1 || clientId > 2147483647) return bad('client_id must be a positive integer');
    const p = add(clientId);
    where.push(`(LOWER(client) = (SELECT LOWER(name) FROM clients WHERE id = ${p}) OR (COALESCE(client, '') = '' AND client_id = ${p}))`);
  }

  if (val('q')) {
    const p = add('%' + val('q').replace(/[\\%_]/g, ch => '\\' + ch) + '%');
    where.push('(' + SR_SEARCH_COLUMNS.map(col => `${col} ILIKE ${p}`).join(' OR ') + ')');
  }
  if (val('status')) {
    if (!SR_STATUSES.includes(val('status'))) return bad('status must be one of: ' + SR_STATUSES.join(', '));
    where.push(`status = ${add(val('status'))}`);
  }
  for (const col of ['site', 'priority', 'category']) {
    if (val(col)) where.push(`${col} = ${add(val(col))}`);
  }
  if (val('assigned_to') === 'Unassigned') {
    where.push(`(assigned_to IS NULL OR assigned_to IN ('', 'Unassigned'))`);
  } else if (val('assigned_to')) {
    // assigned_to is a comma-separated list; match the name anywhere in it.
    where.push(`${add(val('assigned_to'))} = ANY(regexp_split_to_array(assigned_to, '\\s*,\\s*'))`);
  }

  // from/to are whole days in Jamaica time, both inclusive.
  const dateField = val('date_field') || 'created';
  if (dateField !== 'created' && dateField !== 'resolved') return bad("date_field must be 'created' or 'resolved'");
  const from = val('from') ? parseSrSearchDate(val('from')) : '';
  const to = val('to') ? parseSrSearchDate(val('to')) : '';
  if (from === null) return bad('from must be a valid date in YYYY-MM-DD format');
  if (to === null) return bad('to must be a valid date in YYYY-MM-DD format');
  if (from && to && from > to) return bad('from must not be after to');
  const fromP = from ? add(from) : null;
  const toP = to ? add(to) : null;
  const inRange = col => [
    fromP && `${col} >= (${fromP}::date::timestamp AT TIME ZONE '${SR_TIME_ZONE}')`,
    toP && `${col} < ((${toP}::date + 1)::timestamp AT TIME ZONE '${SR_TIME_ZONE}')`,
  ].filter(Boolean);
  where.push(...inRange(dateField === 'resolved' ? 'resolved_at' : 'created_at'));

  const sort = val('sort') || 'created_at';
  if (!Object.prototype.hasOwnProperty.call(SR_SORTS, sort)) return bad('sort must be one of: ' + Object.keys(SR_SORTS).join(', '));
  const dir = (val('dir') || 'desc').toLowerCase();
  if (dir !== 'asc' && dir !== 'desc') return bad("dir must be 'asc' or 'desc'");
  const pageRaw = val('page') || '1';
  const pageSizeRaw = val('page_size') || '50';
  if (!/^\d+$/.test(pageRaw) || Number(pageRaw) < 1) return bad('page must be a positive integer');
  if (!/^\d+$/.test(pageSizeRaw) || Number(pageSizeRaw) < 1) return bad('page_size must be a positive integer');
  const page = Number(pageRaw);
  const pageSize = Math.min(Number(pageSizeRaw), 200);
  const offset = (page - 1) * pageSize;
  if (!Number.isSafeInteger(offset)) return bad('page is too large');

  const whereSql = where.length ? 'WHERE ' + where.join(' AND ') : '';
  // Demo SRs are listed for staff but never counted in their figures.
  const real = isStaff ? ' AND NOT is_demo' : '';
  const resolvedInRange = ["status = 'Resolved'", ...inRange('resolved_at')].join(' AND ') + real;
  try {
    const summaryResult = await pool.query(
      `SELECT COUNT(*)::int AS total,
              COUNT(*) FILTER (WHERE ${SR_OPEN}${real})::int AS open,
              COUNT(*) FILTER (WHERE ${SR_OPEN} AND priority = 'High'${real})::int AS high_open,
              COUNT(*) FILTER (WHERE ${resolvedInRange})::int AS resolved_in_range,
              AVG(EXTRACT(EPOCH FROM (resolved_at - created_at)) / 86400) FILTER (WHERE status = 'Resolved' AND created_at IS NOT NULL AND resolved_at IS NOT NULL${real}) AS avg_resolve_days
       FROM service_requests ${whereSql}`,
      params
    );
    const s = summaryResult.rows[0];
    const result = await pool.query(
      `SELECT * FROM service_requests ${whereSql}
       ORDER BY ${SR_SORTS[sort]} ${dir.toUpperCase()} NULLS LAST, created_at DESC NULLS LAST, id DESC
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, pageSize, offset]
    );
    const rows = result.rows;
    const historyBySr = {};
    if (rows.length) {
      const history = await pool.query('SELECT * FROM sr_history WHERE sr_id = ANY($1) ORDER BY created_at', [rows.map(sr => sr.id)]);
      for (const h of history.rows) (historyBySr[h.sr_id] = historyBySr[h.sr_id] || []).push(h);
    }
    for (const sr of rows) {
      sr.history = historyBySr[sr.id] || [];
      if (sr.related_hardware && typeof sr.related_hardware === 'string') {
        try { sr.related_hardware = JSON.parse(sr.related_hardware); } catch (e) { sr.related_hardware = []; }
      }
      if (!sr.related_hardware) sr.related_hardware = [];
    }
    res.json({
      rows,
      total: s.total,
      page,
      page_size: pageSize,
      summary: {
        open: s.open,
        high_open: s.high_open,
        resolved_in_range: s.resolved_in_range,
        avg_resolve_days: s.avg_resolve_days == null ? null : Math.round(Number(s.avg_resolve_days) * 10) / 10,
      },
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Service requests → EEST support tasks ----
// Each SR is sent to EEST (Operations Center) whenever it's created or
// changes; EEST keeps one support task per SR and closes the SR back through
// PUT /api/integrations/eest/service-requests/:id when the task is completed
// there. Sent through the EEST outbox (queued and retried; see EEST LINK), so
// it never blocks or fails the CAMS request. Off unless EEST_URL (or
// EEST_API_URL) and EEST_INTEGRATION_KEY (or CAMS_INTEGRATION_KEY) are set.
function notifyEest(sr) {
  if (!sr || !sr.id || isDemoSr(sr)) return;
  queueEest('sr', sr.id);
}

// SR-1000..SR-9999 at random, retried until unused; after 20 clashes it
// falls back to SR- and five digits.
async function newSrId() {
  for (let i = 0; i < 20; i++) {
    const srId = `SR-${Math.floor(Math.random() * 9000) + 1000}`;
    if (!(await pool.query('SELECT 1 FROM service_requests WHERE sr_id=$1 LIMIT 1', [srId])).rowCount) return srId;
  }
  return `SR-${Math.floor(Math.random() * 90000) + 10000}`;
}

app.post('/api/service-requests', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { subject, site, category, priority, body, related_hardware } = req.body;
  const assignees = normaliseAssignedTo(req.body.assigned_to);
  if (assignees.error) return res.status(400).json({ error: assignees.error });
  const assigned_to = assignees.value || 'Unassigned';
  try {
    const srId = await newSrId();
    // File the SR under a real client, with client_id and the client name
    // always agreeing. Client accounts get their own client whatever the body
    // says; staff pick one on the form (client_id if valid, else its name).
    let clientRow;
    if (isClientAccount(req)) {
      clientRow = (await pool.query('SELECT id, name FROM clients WHERE id = $1', [req.user.client_id])).rows[0];
    } else {
      const bodyClientId = Number(req.body.client_id);
      if (Number.isInteger(bodyClientId) && bodyClientId > 0 && bodyClientId <= 2147483647) {
        clientRow = (await pool.query('SELECT id, name FROM clients WHERE id = $1', [bodyClientId])).rows[0];
      }
      const clientName = typeof req.body.client === 'string' ? req.body.client.trim() : '';
      if (!clientRow && clientName) {
        clientRow = (await pool.query('SELECT id, name FROM clients WHERE LOWER(name) = LOWER($1) ORDER BY id LIMIT 1', [clientName])).rows[0];
      }
    }
    if (!clientRow) return res.status(400).json({ error: 'Select a valid client for this service request.' });
    const clientId = clientRow.id;
    const client = clientRow.name;
    const result = await pool.query(
      `INSERT INTO service_requests (client_id,sr_id,subject,client,site,category,priority,assigned_to,body,received,created_by,related_hardware) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
      // received is today's date in Jamaica, not the database's (UTC) CURRENT_DATE.
      [clientId, srId, subject, client, site, category, priority, assigned_to, body, jamaicaToday(), req.user.username, JSON.stringify(related_hardware || [])]
    );
    await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [result.rows[0].id, new Date().toLocaleTimeString(), 'Created by ' + req.user.username]);
    await logActivity(clientId, req.user.username, 'Created', 'SR ' + srId + ' created for ' + client);
    notifyEest(result.rows[0]);
    
    // Shared-mailbox token, not req.user.msToken (which expires after ~1h).
    const msToken = await getValidGraphToken();
    if (!msToken) console.error('Cannot send new-SR email — no Graph token available for the shared mailbox');
    if (msToken) {
      const emailBody = `<h2>New Service Request: ${srId}</h2><p><strong>Client:</strong> ${client}</p><p><strong>Site:</strong> ${site}</p><p><strong>Category:</strong> ${category}</p><p><strong>Priority:</strong> ${priority}</p><p><strong>Assigned To:</strong> ${assigned_to}</p><p><strong>Subject:</strong> ${subject}</p><p><strong>Description:</strong> ${body || 'No description'}</p><hr><p>View in CAMS: <a href="${process.env.APP_URL || "https://e-tech-cams.up.railway.app"}">Open Dashboard</a></p>`;
      await sendEmailNotification('support@e-techsystemsja.com', `[CAMS] New SR: ${srId} — ${subject}`, emailBody, `Bearer ${msToken}`);
      
      await emailNewAssignees(result.rows[0], parseAssignees(assigned_to), priority, msToken);
      await notifyRequestReceived(result.rows[0], msToken);
    }

    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// "22 Oct 2026 2:14 PM" in Jamaica time, for stamped SR note lines.
const SR_NOTE_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
function srNoteStamp(date) {
  const p = {};
  new Intl.DateTimeFormat('en-US', { timeZone: 'America/Jamaica', day: 'numeric', month: 'numeric', year: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true })
    .formatToParts(date).forEach(x => { p[x.type] = x.value; });
  return `${p.day} ${SR_NOTE_MONTHS[p.month - 1]} ${p.year} ${p.hour}:${p.minute} ${(p.dayPeriod || '').toUpperCase()}`;
}

app.put('/api/service-requests/:id', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { priority, status } = req.body;
  let { notes } = req.body;
  const assignees = normaliseAssignedTo(req.body.assigned_to);
  if (assignees.error) return res.status(400).json({ error: assignees.error });
  const assigned_to = assignees.value; // undefined = leave as is
  const clientId = req.user.role === 'admin' ? null : req.user.client_id;
  try {
    const current = await pool.query('SELECT * FROM service_requests WHERE id=$1', [id]);
    const oldSr = current.rows[0];
    // A client account may only touch its own client's SRs.
    if (isClientAccount(req) && oldSr && (oldSr.client_id !== req.user.client_id || (isDemoSr(oldSr) && !(await portalDemoOn(oldSr.client_id))))) return res.status(404).json({ error: 'Service request not found' });
    const oldAssigned = oldSr?.assigned_to;
    const oldStatus = oldSr?.status;
    // append_note (field app) adds one stamped line to the existing notes
    // instead of replacing them. A full `notes` value sent in the same
    // request wins and append_note is ignored.
    let noteAdded = false;
    const appendNote = typeof req.body.append_note === 'string' ? req.body.append_note.trim() : '';
    if (notes === undefined && appendNote && oldSr) {
      const line = `[${srNoteStamp(new Date())} · ${req.user.username}] ${appendNote}`;
      notes = oldSr.notes ? `${oldSr.notes}\n${line}` : line;
      noteAdded = true;
    }
    // COALESCE so a partial update (e.g. the field app's "Resolve" button,
    // which only sends {status:'Resolved'}) doesn't wipe out the other
    // fields — this route previously overwrote priority/assigned_to/notes
    // with NULL whenever they weren't included in the request body.
    const query = clientId ? `UPDATE service_requests SET priority=COALESCE($1,priority),assigned_to=COALESCE($2,assigned_to),status=COALESCE($3,status),notes=COALESCE($4,notes),updated_at=CURRENT_TIMESTAMP WHERE id=$5 AND client_id=$6` : `UPDATE service_requests SET priority=COALESCE($1,priority),assigned_to=COALESCE($2,assigned_to),status=COALESCE($3,status),notes=COALESCE($4,notes),updated_at=CURRENT_TIMESTAMP WHERE id=$5`;
    const params = clientId ? [priority,assigned_to,status,notes,id,clientId] : [priority,assigned_to,status,notes,id];
    const updateResult = await pool.query(query, params);
    
    // Track resolution time (resolved_at)
    if (status === 'Resolved' && oldStatus !== 'Resolved') {
      await pool.query('UPDATE service_requests SET resolved_at = CURRENT_TIMESTAMP WHERE id = $1', [id]);
    }
    
    const change = assignees.list && oldSr && updateResult.rowCount > 0 ? assignmentChange(oldAssigned, assignees.list, req.user.username) : null;
    if (change && change.msg) {
      await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [id, new Date().toLocaleTimeString(), change.msg]);
      if (change.added.length) {
        const msToken = await getValidGraphToken();
        if (!msToken) console.error('Cannot send assigned email — no Graph token available for the shared mailbox');
        await emailNewAssignees(oldSr, change.added, priority, msToken);
        if (msToken) await notifyTechnicianAssigned(oldSr, assigned_to, priority, msToken);
      }
    }
    
    // One timeline entry per field that actually changed (an assignee change
    // already got its transfer entry above), and none for a no-op save. A
    // field left out of the body keeps its old value via the COALESCE above,
    // so it isn't a change.
    if (oldSr && updateResult.rowCount > 0) {
      const by = req.user.username;
      const after = (value, before) => (value === undefined || value === null ? before : value);
      const changes = [];
      const newStatus = after(status, oldSr.status);
      const newPriority = after(priority, oldSr.priority);
      if (newStatus !== oldSr.status) changes.push(`Status: ${oldSr.status || '—'} → ${newStatus} by ${by}`);
      if (newPriority !== oldSr.priority) changes.push(`Priority: ${oldSr.priority || '—'} → ${newPriority} by ${by}`);
      if ((after(notes, oldSr.notes) || '') !== (oldSr.notes || '')) changes.push(noteAdded ? `Note added by ${by}` : `Notes updated by ${by}`);
      for (const msg of changes) {
        await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [id, new Date().toLocaleTimeString(), msg]);
      }
    }
    const logClientId = clientId || 1;
    if (!isDemoSr(oldSr)) await logActivity(logClientId, req.user.username, 'Updated', 'SR ' + id + (status ? ' updated to ' + status : noteAdded ? ' note added' : ' updated'));
    
    if (status === 'Resolved' && oldStatus !== 'Resolved' && !isDemoSr(oldSr)) {
      const updated = await pool.query('SELECT * FROM service_requests WHERE id=$1', [id]);
      const sr = updated.rows[0];
      const history = await pool.query('SELECT * FROM sr_history WHERE sr_id=$1 ORDER BY created_at', [id]);
      // Uses the self-refreshing shared-mailbox token (same as
      // runMonthlyReports()) instead of req.user.msToken — the old
      // approach silently skipped this email whenever the person who
      // resolved the ticket didn't happen to have a live Microsoft session
      // at that exact moment, the same failure mode that used to make the
      // monthly reports go silently missing.
      const graphToken = await getValidGraphToken();
      if (graphToken) {
        const authHeader = `Bearer ${graphToken}`;
        const resolvedSubject = `[CAMS] RESOLVED: ${sr.sr_id} — ${sr.subject}`;
        const reportBody = `<h2>Service Request Resolved: ${sr.sr_id}</h2><p><strong>Client:</strong> ${sr.client}</p><p><strong>Site:</strong> ${sr.site}</p><p><strong>Category:</strong> ${sr.category}</p><p><strong>Priority:</strong> ${sr.priority}</p><p><strong>Subject:</strong> ${sr.subject}</p><p><strong>Created By:</strong> ${sr.created_by}</p><p><strong>Resolved By:</strong> ${req.user.username}</p><p><strong>Resolution Notes:</strong> ${notes||'No notes'}</p><hr><h3>Timeline</h3><ul>${history.rows.map(h=>`<li>${h.time} — ${h.msg}</li>`).join('')}</ul><hr><p>View in CAMS: <a href="${process.env.APP_URL || "https://e-tech-cams.up.railway.app"}">Open Dashboard</a></p>`;
        await sendEmailNotification('support@e-techsystemsja.com', resolvedSubject, reportBody, authHeader);

        // Also notify the SR's client's own registered users (the new
        // per-person client accounts), one email per recipient rather than
        // one email with everyone in To/CC. Most clients have no registered
        // users yet (still on the shared KFTL/KWL/PAJ-style logins), so
        // this is expected to no-op for now — that's fine, the support@
        // email above always goes out regardless.
        const clientUsersNotified = await notifyClientUsers(sr.client_id, resolvedSubject, reportBody, graphToken, sr);
        await logActivity(logClientId, req.user.username, 'Notified', `SR ${sr.sr_id} resolution emailed to support@e-techsystemsja.com` + (clientUsersNotified > 0 ? ` and ${clientUsersNotified} registered client user${clientUsersNotified === 1 ? '' : 's'}` : ' (no registered client users to notify)'));
      } else {
        console.error('Cannot send SR-resolved email — no Graph token available for the shared mailbox');
      }
    }
    
    const updated = await pool.query('SELECT * FROM service_requests WHERE id=$1', [id]);
    if (updateResult.rowCount > 0) notifyEest(updated.rows[0]);
    res.json({ success: true, data: updated.rows[0] });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/service-requests/:id/transfer', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin' && req.user.role !== 'technician') return res.status(403).json({ error: 'E-Tech staff only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const assignees = normaliseAssignedTo(req.body.assigned_to);
  if (assignees.error) return res.status(400).json({ error: assignees.error });
  if (!assignees.list) return res.status(400).json({ error: 'assigned_to is required' });
  const assigned_to = assignees.value;
  try {
    const current = await pool.query('SELECT * FROM service_requests WHERE id=$1', [id]);
    if (!current.rows[0]) return res.status(404).json({ error: 'Service request not found' });
    const oldAssigned = current.rows[0].assigned_to;
    await pool.query('UPDATE service_requests SET assigned_to=$1,updated_at=CURRENT_TIMESTAMP WHERE id=$2', [assigned_to, id]);
    const change = assignmentChange(oldAssigned, assignees.list, req.user.username);
    if (change.msg) {
      await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [id, new Date().toLocaleTimeString(), change.msg]);
      if (!isDemoSr(current.rows[0])) await logActivity(1, req.user.username, 'Assigned', 'SR ' + id + ' assigned to ' + assigned_to);
    }
    if (change.added.length) {
      const msToken = await getValidGraphToken();
      if (!msToken) console.error('Cannot send assigned email — no Graph token available for the shared mailbox');
      await emailNewAssignees(current.rows[0], change.added, null, msToken);
      if (msToken) await notifyTechnicianAssigned(current.rows[0], assigned_to, null, msToken);
    }
    
    const updated = await pool.query('SELECT * FROM service_requests WHERE id=$1', [id]);
    notifyEest(updated.rows[0]);
    res.json({ success: true, data: updated.rows[0] });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- SR chat (FEAT-005) ----
// A short thread on every SR between E-Tech staff and the client's users.
// Plain text (escaped wherever it's shown), never edited or deleted. Staff
// can mark a message as a question for the client, which sets the SR to
// "Waiting on client"; the client's reply puts it back to In Progress.
const SR_MESSAGE_MAX = 2000;
const SR_WAITING = 'Waiting on client';
function isEtechStaff(req) { return req.user.role === 'admin' || req.user.role === 'technician'; }
// Who is reading, for unread counts.
function srReaderKey(req) {
  return isClientAccount(req) ? 'u' + req.user.id : 'staff:' + String(req.user.username || req.user.email || req.user.id || '').toLowerCase();
}
// Client admins see all of their client's SRs; client users those at a site
// in their zones, or that they raised.
function clientCanSeeSr(req, sr) {
  if (!sr || sr.client_id !== req.user.client_id) return false;
  if (req.user.role !== 'client_user') return true;
  return (req.user.zones || []).includes(sr.site) || String(sr.created_by || '').toLowerCase() === String(req.user.email || '').toLowerCase();
}
// The SR if this user may read and post on it, else null.
async function srForMessages(req, id) {
  if (!/^\d{1,9}$/.test(String(id))) return null;
  const sr = (await pool.query('SELECT * FROM service_requests WHERE id=$1', [id])).rows[0];
  if (!sr) return null;
  if (isClientAccount(req)) return clientCanSeeSr(req, sr) && (!isDemoSr(sr) || await portalDemoOn(sr.client_id)) ? sr : null;
  return isEtechStaff(req) ? sr : null;
}
// author_org: the client's name on client messages, shown as "Jane Brown · KFTL" (FEAT-008).
const srMessageOut = (m, sr) => ({ id: m.id, sr_id: m.sr_id, author_name: m.author_name, author_side: m.author_side, author_org: m.author_side === 'client' ? ((sr && sr.client) || '') : 'E-Tech', via_email: !!m.via_email, body: m.body, asks_client: m.asks_client, created_at: m.created_at });
async function markSrRead(srId, reader) {
  await pool.query(`INSERT INTO sr_message_reads (sr_id, user_id, last_read_id, last_read_at)
      SELECT $1, $2, COALESCE(MAX(id), 0), CURRENT_TIMESTAMP FROM sr_messages WHERE sr_id = $1
    ON CONFLICT (sr_id, user_id) DO UPDATE SET last_read_id = GREATEST(sr_message_reads.last_read_id, EXCLUDED.last_read_id), last_read_at = CURRENT_TIMESTAMP`,
    [srId, reader]);
}

// Staff message: the client user who raised the SR and the client's admins.
// Client message: support@ and the SR's assigned technicians. One email each,
// through the shared mailbox.
// skip: the sender's own address (a reply by email isn't sent back to them).
async function emailSrMessage(sr, msg, skip) {
  if (isDemoSr(sr)) return;
  const token = await getValidGraphToken();
  if (!token) return console.error('Cannot send SR message email — no Graph token available for the shared mailbox');
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  const fromEtech = msg.author_side === 'etech';
  const heading = fromEtech ? `E-Tech replied to ${sr.sr_id}` : `${msg.author_name} replied on ${sr.sr_id}`;
  const subject = `[CAMS] ${heading} · ${sr.subject || 'Service request'}`;
  const html = `<h2>${escapeHtml(heading)}</h2>` +
    `<p><strong>Subject:</strong> ${escapeHtml(sr.subject || '—')}</p><p><strong>Site:</strong> ${escapeHtml(sr.site || '—')}</p>` +
    (msg.asks_client ? '<p><strong>E-Tech is waiting for your reply.</strong></p>' : '') +
    `<blockquote style="border-left:3px solid #6366f1;margin:12px 0;padding:8px 12px;white-space:pre-wrap;">${escapeHtml(msg.body)}</blockquote>` +
    `<p><strong>From:</strong> ${escapeHtml(msg.author_name)}</p>` +
    `<p><a href="${appUrl}" style="display:inline-block;padding:10px 18px;background:#6366f1;color:#ffffff;border-radius:6px;text-decoration:none;">Open in CAMS</a></p>`;
  if (fromEtech) {
    if (!sr.client_id) return;
    // The person who raised it (Replies on my service requests) and the
    // client admins (Updates on all my organisation's service requests), each
    // only if they want it (FEAT-010).
    const creator = String(sr.created_by || '').toLowerCase();
    for (const u of await clientUsersWithPrefs(sr.client_id)) {
      const key = u.email === creator ? 'sr_own' : (u.role === 'client_admin' ? 'sr_all' : null);
      if (!key || !u.prefs[key] || u.email === String(skip || '').toLowerCase()) continue;
      await sendSrEmail(u.email, subject, html + await emailPrefsFooter(u.email, key), sr, `Bearer ${token}`);
    }
    return;
  }
  const to = [ADMIN_EMAIL, ...parseAssignees(sr.assigned_to).map(n => TECH_EMAILS[n]).filter(Boolean)];
  for (const email of [...new Set(to)]) if (email.toLowerCase() !== String(skip || '').toLowerCase()) await sendSrEmail(email, subject, html, sr, `Bearer ${token}`);
}

// ---- Email replies into the SR chat (FEAT-009) ----
// Every 2 minutes (and when someone opens the Support Inbox) new inbox mail is
// matched to an SR: same conversation, then In-Reply-To / References naming
// an SR email CAMS sent, then exactly one [SR-1234] tag in the subject. No
// match: left in the inbox as today; the body is never used to guess. The
// sender must be someone on that SR (a user of its client who can see it, or
// E-Tech staff), else it's flagged "Sender isn't on this request" and left.
// Automatic replies and demo SRs are ignored. Only the new text (quoted
// history and signatures cut) is added, as a message "via email", with the
// same effects as replying in CAMS; then the email moves to "Filed to service
// requests". Each email is handled once (by internetMessageId).
const SR_FILED_FOLDER = 'Filed to service requests';
const SR_SENDER_FLAG = "Sender isn't on this request";
const STAFF_DOMAIN = '@e-techsystemsja.com';
let srRepliesRunning = null;
let srFiledFolderId = null;

const headerOf = (msg, name) => ((msg.internetMessageHeaders || []).find(h => String(h.name).toLowerCase() === name) || {}).value || '';
function isAutoReply(msg) {
  const from = String(msg.from?.emailAddress?.address || '').toLowerCase();
  const subject = String(msg.subject || '');
  const auto = headerOf(msg, 'auto-submitted').toLowerCase();
  if (auto && auto !== 'no') return true;
  if (headerOf(msg, 'x-autoreply') || headerOf(msg, 'x-autorespond')) return true;
  if (/^(bulk|junk|list|auto_reply)$/i.test(headerOf(msg, 'precedence').trim())) return true;
  if (/^<?>?$/.test(headerOf(msg, 'return-path').trim()) && headerOf(msg, 'return-path') !== '') return true;
  if (/^(mailer-daemon|postmaster|no-?reply|do-?not-?reply|donotreply)\b/i.test(from.split('@')[0] || '')) return true;
  return /^(automatic reply|auto(matic)?[- ]?reply|auto:|out of (the )?office|undeliverable|undelivered|delivery status notification|mail delivery (failed|failure)|returned mail)/i.test(subject.trim());
}
// Only what's new in a reply: cut at the quoted earlier email or a "-- "
// signature line; drop ">" lines.
function newReplyText(text) {
  const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i], s = line.trim();
    if (/^-{2,}\s*Original Message\s*-{2,}$/i.test(s) || /^_{10,}$/.test(s)) break;
    if (/^On\b.{0,250}\bwrote:$/i.test(s)) break;
    if (/^On\b/.test(s) && s.length < 250 && i + 1 < lines.length && /\bwrote:$/i.test(lines[i + 1].trim())) break;
    if (/^From:\s/i.test(s) && lines.slice(i + 1, i + 6).some(x => /^(Sent|Date|To|Subject|Cc):\s/i.test(x.trim()))) break;
    if (line === '-- ' || s === '--') break;
    if (/^>/.test(s)) continue;
    out.push(line.replace(/\s+$/, ''));
  }
  return out.join('\n').replace(/\n{3,}/g, '\n\n').trim().slice(0, SR_MESSAGE_MAX);
}
async function matchSrForEmail(msg) {
  const byConv = msg.conversationId ? (await pool.query('SELECT sr_id FROM sr_email_threads WHERE conversation_id=$1 ORDER BY id DESC LIMIT 1', [msg.conversationId])).rows[0] : null;
  let srRowId = byConv && byConv.sr_id;
  if (!srRowId) {
    const ids = (headerOf(msg, 'in-reply-to') + ' ' + headerOf(msg, 'references')).match(/<[^<>\s]+>/g) || [];
    if (ids.length) {
      const hit = (await pool.query('SELECT sr_id FROM sr_email_threads WHERE internet_message_id = ANY($1::text[]) ORDER BY id DESC LIMIT 1', [ids])).rows[0];
      srRowId = hit && hit.sr_id;
    }
  }
  if (!srRowId) {
    const tags = [...new Set((String(msg.subject || '').match(/\[SR-\d{4,5}\]/gi) || []).map(t => t.slice(1, -1).toUpperCase()))];
    if (tags.length === 1) {
      const rows = (await pool.query('SELECT id FROM service_requests WHERE UPPER(sr_id)=$1', [tags[0]])).rows;
      if (rows.length === 1) srRowId = rows[0].id;
    }
  }
  return srRowId ? (await pool.query('SELECT * FROM service_requests WHERE id=$1', [srRowId])).rows[0] || null : null;
}
// Who sent it, if they're on this SR: { name, side, readerKey } or null.
async function srEmailSender(sr, from, displayName) {
  if (from.endsWith(STAFF_DOMAIN) && from !== SHARED_MAILBOX) {
    const tech = Object.keys(TECH_EMAILS).find(n => TECH_EMAILS[n].toLowerCase() === from);
    const name = tech || String(displayName || '').trim() || from;
    return { name, side: 'etech', readerKey: 'staff:' + name.toLowerCase() };
  }
  const u = (await pool.query("SELECT * FROM users WHERE LOWER(email)=$1 AND status='active' AND client_id=$2", [from, sr.client_id])).rows[0];
  if (!u) return null;
  if (u.role === 'client_user') {
    const zones = (await pool.query('SELECT z.name FROM user_zone_access uza JOIN zones z ON z.id=uza.zone_id WHERE uza.user_id=$1', [u.id])).rows.map(r => r.name);
    if (!zones.includes(sr.site) && String(sr.created_by || '').toLowerCase() !== from) return null;
  }
  return { name: personName(u), side: 'client', readerKey: 'u' + u.id };
}
async function srFiledFolder(authHeader) {
  if (srFiledFolderId) return srFiledFolderId;
  const found = (await axios.get(`${GRAPH_MAILBOX}/mailFolders`, { headers: { Authorization: authHeader }, timeout: 15000, params: { $filter: `displayName eq '${SR_FILED_FOLDER}'`, $select: 'id' } })).data.value[0];
  srFiledFolderId = found ? found.id : (await axios.post(`${GRAPH_MAILBOX}/mailFolders`, { displayName: SR_FILED_FOLDER }, { headers: { Authorization: authHeader, 'Content-Type': 'application/json' }, timeout: 15000 })).data.id;
  return srFiledFolderId;
}
async function recordInbound(msg, srId, outcome, detail) {
  await pool.query('INSERT INTO sr_email_inbound (internet_message_id, graph_id, sr_id, outcome, detail) VALUES ($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', [msg.internetMessageId, msg.id, srId || null, outcome, detail || null]);
}
async function fileSrReply(msg, authHeader) {
  const imid = msg.internetMessageId;
  if (!imid || (await pool.query('SELECT 1 FROM sr_email_inbound WHERE internet_message_id=$1', [imid])).rowCount) return null;
  const from = String(msg.from?.emailAddress?.address || '').toLowerCase();
  if (!from || from === SHARED_MAILBOX) return recordInbound(msg, null, 'own');
  if (isAutoReply(msg)) return recordInbound(msg, null, 'automatic');
  const sr = await matchSrForEmail(msg);
  if (!sr) return recordInbound(msg, null, 'no-match');
  if (isDemoSr(sr)) return recordInbound(msg, sr.id, 'demo');
  const who = await srEmailSender(sr, from, msg.from?.emailAddress?.name);
  if (!who) {
    await axios.patch(`${GRAPH_MAILBOX}/messages/${encodeURIComponent(msg.id)}`, { flag: { flagStatus: 'flagged' }, categories: [...new Set([...(msg.categories || []), SR_SENDER_FLAG])] },
      { headers: { Authorization: authHeader, 'Content-Type': 'application/json' }, timeout: 15000 }).catch(err => console.error('Could not flag the email:', err.message));
    return recordInbound(msg, sr.id, 'sender-not-on-request', from);
  }
  const text = newReplyText(msg.body?.content || '');
  if (!text) return recordInbound(msg, sr.id, 'empty');
  const fromClient = who.side === 'client';
  const saved = (await pool.query(
    `INSERT INTO sr_messages (sr_id, author_user_id, author_name, author_side, body, asks_client, via_email) VALUES ($1,$2,$3,$4,$5,FALSE,TRUE) RETURNING *`,
    [sr.id, who.readerKey, who.name, who.side, text])).rows[0];
  await recordInbound(msg, sr.id, 'filed');
  await markSrRead(sr.id, who.readerKey);
  const status = fromClient && sr.status === SR_WAITING ? 'In Progress' : sr.status;
  if (status !== sr.status) {
    await pool.query('UPDATE service_requests SET status=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2', [status, sr.id]);
    await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [sr.id, new Date().toLocaleTimeString(), `Status: ${sr.status || '—'} → ${status} by ${who.name} (email reply)`]);
    notifyEest({ ...sr, status });
  }
  await logActivity(sr.client_id || 1, who.name, 'Message', `SR ${sr.sr_id}: email reply from ${fromClient ? 'the client' : 'E-Tech'} added to the chat` + (status !== sr.status ? ` (now ${status})` : ''));
  queueEest('sr-message', saved.id);
  emailSrMessage({ ...sr, status }, saved, from).catch(err => console.error('SR message email failed:', err.message));
  try {
    await axios.post(`${GRAPH_MAILBOX}/messages/${encodeURIComponent(msg.id)}/move`, { destinationId: await srFiledFolder(authHeader) }, { headers: { Authorization: authHeader, 'Content-Type': 'application/json' }, timeout: 15000 });
  } catch (err) { console.error('Could not move the filed email:', err.response?.data?.error?.message || err.message); }
  return 'filed';
}
// Checks the last 7 days of inbox mail. One run at a time; a Graph failure
// just waits for the next run.
function processSrReplies() {
  if (srRepliesRunning) return srRepliesRunning;
  srRepliesRunning = (async () => {
    let filed = 0;
    if (!dbConnected) return filed;
    const token = await getValidGraphToken();
    if (!token) return filed;
    const authHeader = `Bearer ${token}`;
    try {
      const since = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
      const list = (await axios.get(`${GRAPH_MAILBOX}/mailFolders/inbox/messages`, {
        headers: { Authorization: authHeader, Prefer: 'outlook.body-content-type="text"' }, timeout: 20000,
        params: { $top: 50, $orderby: 'receivedDateTime desc', $filter: `receivedDateTime ge ${since}`, $select: 'id,subject,from,conversationId,internetMessageId,internetMessageHeaders,body,categories' },
      })).data.value || [];
      for (const msg of list.reverse()) {
        try { if (await fileSrReply(msg, authHeader) === 'filed') filed++; }
        catch (err) { console.error('Email reply filing failed:', err.message); }
      }
    } catch (err) {
      console.error('Checking the mailbox for SR replies failed:', err.response?.data?.error?.message || err.message);
    }
    return filed;
  })().finally(() => { srRepliesRunning = null; });
  return srRepliesRunning;
}
setInterval(() => { processSrReplies().catch(() => {}); }, 2 * 60 * 1000);

// For each SR the user can see that has messages: the unread count and, while
// it's Waiting on client, the latest question (client "Needs your attention").
app.get('/api/service-requests/message-summary', authMiddleware, async (req, res) => {
  if (!isClientAccount(req) && !isEtechStaff(req)) return res.status(403).json({ error: 'Not authorized' });
  if (!dbConnected) return res.json([]);
  try {
    const reader = srReaderKey(req);
    const clientId = isClientAccount(req) ? req.user.client_id : null;
    const rows = (await pool.query(`
      SELECT s.id, s.sr_id AS sr_code, s.site, s.created_by, s.client_id, s.status, s.is_demo,
        COUNT(*) FILTER (WHERE m.id > COALESCE(r.last_read_id, 0) AND COALESCE(m.author_user_id, '') <> $1)::int AS unread,
        COUNT(*)::int AS total,
        (SELECT row_to_json(q) FROM (SELECT body, author_name, created_at FROM sr_messages WHERE sr_id = s.id AND author_side = 'etech' ORDER BY id DESC LIMIT 1) q) AS last_etech
      FROM sr_messages m
      JOIN service_requests s ON s.id = m.sr_id
      LEFT JOIN sr_message_reads r ON r.sr_id = m.sr_id AND r.user_id = $1
      WHERE ($2::int IS NULL OR (s.client_id = $2 AND ${srDemoVisible('s')}))
      GROUP BY s.id, s.sr_id, s.site, s.created_by, s.client_id, s.status, s.is_demo`, [reader, clientId])).rows;
    const visible = isClientAccount(req) ? rows.filter(r => clientCanSeeSr(req, r)) : rows;
    res.json(visible.map(r => ({
      // Demo threads never add to a staff member's unread count.
      id: r.id, sr_id: r.sr_code, unread: r.is_demo && !clientId ? 0 : r.unread, total: r.total,
      question: r.status === SR_WAITING && r.last_etech ? r.last_etech : null,
    })));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// The thread, oldest first. Reading it clears the reader's unread count.
app.get('/api/service-requests/:id/messages', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json({ messages: [] });
  try {
    const sr = await srForMessages(req, req.params.id);
    if (!sr) return res.status(404).json({ error: 'Service request not found' });
    const rows = (await pool.query('SELECT * FROM sr_messages WHERE sr_id=$1 ORDER BY id', [sr.id])).rows;
    await markSrRead(sr.id, srReaderKey(req));
    res.json({ messages: rows.map(m => srMessageOut(m, sr)), status: sr.status });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Body: { body, waiting_on_client } (waiting_on_client: staff only, open SRs).
app.post('/api/service-requests/:id/messages', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const text = typeof req.body?.body === 'string' ? req.body.body.replace(/\r\n?/g, '\n').trim() : '';
  if (!text) return res.status(400).json({ error: 'Write a message first' });
  if (text.length > SR_MESSAGE_MAX) return res.status(400).json({ error: `Messages can be up to ${SR_MESSAGE_MAX} characters` });
  try {
    const sr = await srForMessages(req, req.params.id);
    if (!sr) return res.status(404).json({ error: 'Service request not found' });
    const fromClient = isClientAccount(req);
    const name = fromClient ? (req.user.name || req.user.email || 'Client') : (req.user.username || 'E-Tech');
    const open = !['Resolved', 'Retracted'].includes(sr.status);
    const asks = !fromClient && open && req.body.waiting_on_client === true;
    const reader = srReaderKey(req);
    const msg = (await pool.query(
      `INSERT INTO sr_messages (sr_id, author_user_id, author_name, author_side, body, asks_client) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
      [sr.id, reader, name, fromClient ? 'client' : 'etech', text, asks])).rows[0];
    await markSrRead(sr.id, reader);
    let status = sr.status;
    if (asks) status = SR_WAITING;
    else if (fromClient && sr.status === SR_WAITING) status = 'In Progress';
    if (status !== sr.status) {
      await pool.query('UPDATE service_requests SET status=$1, updated_at=CURRENT_TIMESTAMP WHERE id=$2', [status, sr.id]);
      await pool.query('INSERT INTO sr_history (sr_id,time,msg) VALUES ($1,$2,$3)', [sr.id, new Date().toLocaleTimeString(), `Status: ${sr.status || '—'} → ${status} by ${name}`]);
    }
    if (!isDemoSr(sr)) {
      await logActivity(sr.client_id || 1, name, 'Message', `SR ${sr.sr_id}: message from ${fromClient ? 'the client' : 'E-Tech'}` + (status !== sr.status ? ` (now ${status})` : ''));
      queueEest('sr-message', msg.id);
    }
    if (status !== sr.status) notifyEest({ ...sr, status });
    res.json({ message: srMessageOut(msg, sr), status });
    emailSrMessage({ ...sr, status }, msg).catch(err => console.error('SR message email failed:', err.message));
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// CLIENT TICKER
// ============================================================
// Live, client-specific lines for the scrolling ticker on a client's
// dashboard: what needs attention now, then recent progress. Client
// accounts only — staff never see it.

// [table, readable type word, dashboard tab the device lives on]
const TICKER_ASSET_TABLES = [
  ['cameras', 'camera', 'cameras'],
  ['doors', 'door', 'doors'],
  ['servers', 'server', 'compute'],
  ['storage', 'storage', 'compute'],
  ['switches', 'switch', 'networking'],
  ['intrusion', 'intrusion point', 'intrusion'],
  ['stations', 'workstation', 'controlcenter'],
  ['monitors', 'monitor', 'controlcenter'],
];
const TICKER_TIME_ZONE = 'America/Jamaica';
// Shown only when there is nothing live to say — never mixed with live items.
const TICKER_FALLBACK_LINES = ['24 Hour Support from E-Tech Systems', 'Send us a service request', 'Update asset statuses', 'Visit us at e-techsystemsja.com'];

function tickerJamaicaYMD(date) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: TICKER_TIME_ZONE, year: 'numeric', month: '2-digit', day: '2-digit' }).format(date);
}

// "today", "yesterday", a weekday name within the week, else "15 Oct".
function tickerRelativeDay(date, now) {
  const days = Math.round((Date.parse(tickerJamaicaYMD(now)) - Date.parse(tickerJamaicaYMD(date))) / 86400000);
  if (days <= 0) return 'today';
  if (days === 1) return 'yesterday';
  if (days < 7) return new Intl.DateTimeFormat('en-US', { timeZone: TICKER_TIME_ZONE, weekday: 'long' }).format(date);
  return new Intl.DateTimeFormat('en-GB', { timeZone: TICKER_TIME_ZONE, day: 'numeric', month: 'short' }).format(date);
}

const tickerPlural = (n, word, many) => `${n} ${n === 1 ? word : (many || word + 's')}`;

app.get('/api/ticker', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Not authorized' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const clientId = req.user.client_id;
  // Same SR scope as the SR list: their client_id, and the SR's client name
  // must be theirs too. New SRs are now stored with the correct client_id;
  // the name check protects older staff-created SRs filed with client_id=1.
  const srScope = `client_id = $1 AND LOWER(COALESCE(client, '')) = (SELECT LOWER(name) FROM clients WHERE id = $1) AND ${srDemoVisible()}`;
  const open = `COALESCE(status, '') NOT IN ('Resolved', 'Retracted')`;
  const high = `priority ILIKE '%high%'`;
  try {
    const [assets, openCounts, openTop, recent, month] = await Promise.all([
      pool.query(
        TICKER_ASSET_TABLES.map(([table, type, tab], i) =>
          `SELECT name, zone, status, '${type}' AS type, '${tab}' AS tab, ${i} AS ord FROM ${table} WHERE client_id = $1`
        ).join(' UNION ALL ') + ' ORDER BY ord, zone, name',
        [clientId]
      ),
      pool.query(`SELECT COUNT(*)::int AS open, COUNT(*) FILTER (WHERE ${high})::int AS high FROM service_requests WHERE ${srScope} AND ${open}`, [clientId]),
      pool.query(
        `SELECT sr_id, subject, status, assigned_to FROM service_requests WHERE ${srScope} AND ${open}
         ORDER BY (${high}) DESC, created_at DESC NULLS LAST, id DESC LIMIT 3`,
        [clientId]
      ),
      pool.query(
        `SELECT sr_id, subject, assigned_to, resolved_at FROM service_requests
         WHERE ${srScope} AND status = 'Resolved' AND resolved_at >= CURRENT_TIMESTAMP - INTERVAL '7 days'
         ORDER BY resolved_at DESC LIMIT 3`,
        [clientId]
      ),
      pool.query(
        `SELECT COUNT(*)::int AS closed,
                AVG(EXTRACT(EPOCH FROM (resolved_at - created_at))) FILTER (WHERE created_at IS NOT NULL) AS avg_seconds
         FROM service_requests
         WHERE ${srScope} AND status = 'Resolved'
           AND resolved_at >= (date_trunc('month', CURRENT_TIMESTAMP AT TIME ZONE '${TICKER_TIME_ZONE}') AT TIME ZONE '${TICKER_TIME_ZONE}')`,
        [clientId]
      ),
    ]);

    const items = [];
    const now = new Date();

    // 1. All-clear when every device is up (offline devices are not listed).
    const devices = filterByZoneAccess(assets.rows, req);
    const isOnline = d => ['online', 'working'].includes(String(d.status || '').trim().toLowerCase());
    if (devices.length && devices.every(isOnline)) {
      const sites = new Set(devices.map(d => (d.zone || '').trim()).filter(Boolean)).size;
      items.push({ kind: 'all_clear', text: `All ${tickerPlural(devices.length, 'device')} online` + (sites ? ` across ${tickerPlural(sites, 'site')}` : ''), priority: 'info' });
    }

    // 3. Open requests.
    const { open: openCount, high: highCount } = openCounts.rows[0];
    if (openCount) {
      items.push({ kind: 'open_requests', text: tickerPlural(openCount, 'open request') + (highCount ? ` · ${highCount} high priority` : ''), priority: highCount ? 'high' : 'normal' });
    }

    // 4. Who's handling what.
    for (const sr of openTop.rows) {
      const who = sr.assigned_to && sr.assigned_to !== 'Unassigned' ? `${sr.assigned_to} assigned` : 'awaiting assignment';
      items.push({ kind: 'assignment', text: `${sr.sr_id} ${sr.subject || ''}`.trim() + ` — ${sr.status || 'Open'}, ${who}`, priority: 'normal', link: { type: 'sr', sr_id: sr.sr_id } });
    }

    // 5. Recently resolved.
    for (const sr of recent.rows) {
      const by = sr.assigned_to && sr.assigned_to !== 'Unassigned' ? ` (${sr.assigned_to})` : '';
      items.push({ kind: 'resolved', text: `Resolved ${tickerRelativeDay(new Date(sr.resolved_at), now)}: ${sr.sr_id} ${sr.subject || ''}`.trim() + by, priority: 'info', link: { type: 'sr', sr_id: sr.sr_id } });
    }

    // 6. This month's response record.
    const { closed, avg_seconds } = month.rows[0];
    if (closed) {
      let avg = '';
      if (avg_seconds != null) {
        const hours = Number(avg_seconds) / 3600;
        avg = hours < 1 ? 'under an hour' : hours < 24 ? tickerPlural(Math.round(hours), 'hour') : `${(hours / 24).toFixed(1)} days`;
        avg = `Average resolution this month: ${avg} · `;
      }
      items.push({ kind: 'response_time', text: avg + tickerPlural(closed, 'request') + ' closed' + (avg ? '' : ' this month'), priority: 'info' });
    }

    if (!items.length) {
      for (const text of TICKER_FALLBACK_LINES) items.push({ kind: 'fallback', text, priority: 'info' });
    }
    res.json({ items, generated_at: now.toISOString() });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// CLIENTS
// ============================================================

app.get('/api/client-names', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const result = await pool.query('SELECT id,name FROM clients ORDER BY LOWER(name)');
    res.json(result.rows);
  } catch (err) { res.json([]); }
});

app.get('/api/clients', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.json([]);
  try {
    const result = await pool.query(`SELECT id,name,full_name,email,phone,address,logo_url,logo_full_url,logo_keep_colours,logo_dark_url,logo_full_dark_url,logo_display,maintenance_sla,
      to_char(sla_start,'YYYY-MM-DD') AS sla_start, to_char(sla_end,'YYYY-MM-DD') AS sla_end, sla_interval_months,
      ${slaMonthsSql('clients.id')} AS service_interval_months, portal_demo,
      (SELECT COUNT(*)::int FROM service_requests s WHERE s.client_id = clients.id AND s.is_demo) AS demo_srs, eest_client_id FROM clients ORDER BY LOWER(name)`);
    // INT-8: where this client's portal users are managed (EEST's client page).
    const ops = eestAppUrl();
    // FEAT-010: kinds of email that no active user of the client gets any more.
    const byClient = {};
    for (const u of (await pool.query("SELECT client_id, role, email_prefs FROM users WHERE status='active'")).rows) (byClient[u.client_id] = byClient[u.client_id] || []).push(emailPrefsOf(u));
    const gaps = id => (byClient[id] || []).length ? EMAIL_PREFS.filter(p => byClient[id].every(x => !x[p.key])).map(p => p.label) : [];
    res.json(result.rows.map(r => ({ ...r, email_gaps: gaps(r.id), users_url: ops && r.eest_client_id ? `${ops}/clients/${encodeURIComponent(r.eest_client_id)}?tab=users` : (ops ? `${ops}/clients` : ''), edit_url: ops ? (r.eest_client_id ? `${ops}/clients/${encodeURIComponent(r.eest_client_id)}?view=clients` : `${ops}/clients?view=cams`) : '' })));
  } catch (err) { res.json([]); }
});

// The signed-in client's own name and logos, for their top bar and avatar.
app.get('/api/my-client', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Client accounts only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    // FEAT-011: whether the client has an active Maintenance SLA (labels "Recommended next service due" without one).
    const result = await pool.query(`SELECT id,name,logo_url,logo_full_url,logo_keep_colours,logo_dark_url,logo_full_dark_url,logo_display,
      (maintenance_sla AND (sla_end IS NULL OR sla_end >= $2::date)) AS sla_active FROM clients WHERE id=$1`, [req.user.client_id, jamaicaToday()]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Client not found' });
    // The dashboard checks this on every load to decide on the walkthrough.
    const me = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
    res.json({ ...result.rows[0], onboarding_required: onboardingRequired(me.rows[0] || req.user), name_required: nameRequired(me.rows[0]) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- My email settings (FEAT-010) ----
app.get('/api/me/email-prefs', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Client accounts only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const u = (await pool.query('SELECT role, email_prefs FROM users WHERE id=$1', [req.user.id])).rows[0];
    res.json({ options: EMAIL_PREFS, prefs: emailPrefsOf(u) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
app.put('/api/me/email-prefs', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Client accounts only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const u = (await pool.query('SELECT role, email_prefs FROM users WHERE id=$1', [req.user.id])).rows[0];
    const prefs = emailPrefsOf(u);
    for (const k of EMAIL_PREF_KEYS) if (typeof req.body?.[k] === 'boolean') prefs[k] = req.body[k];
    await pool.query('UPDATE users SET email_prefs=$1 WHERE id=$2', [JSON.stringify(prefs), req.user.id]);
    await logActivity(req.user.client_id, req.user.email, 'Updated', 'Changed their email settings');
    res.json({ prefs });
  } catch (err) { res.status(500).json({ error: err.message }); }
});
// The footer link: a page with one button that turns off only that kind of
// email (a button, so mail scanners opening the link change nothing).
function emailPrefPage(title, body) {
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  return `<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)} — CAMS</title><style>body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0e14;color:#e8ecf3;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:16px}.c{max-width:420px;background:#141924;border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:28px}h2{margin:0 0 10px;font-size:19px}p{font-size:14px;line-height:1.5;color:rgba(255,255,255,.75)}button{padding:10px 18px;border:0;border-radius:8px;background:#4f8cf7;color:#fff;font-size:14px;font-weight:600;cursor:pointer}a{color:#60a5fa}</style></head><body><div class="c"><h2>${escapeHtml(title)}</h2>${body}<p><a href="${appUrl}">Open CAMS</a> to change all your email settings under My email settings.</p></div></body></html>`;
}
async function oneClickPref(req) {
  const [id, key, sig] = String(req.query.t || '').split('.');
  if (!/^\d+$/.test(id || '') || !EMAIL_PREF_KEYS.includes(key) || !sig) return null;
  const want = emailPrefSig(id, key);
  if (sig.length !== want.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(want))) return null;
  const u = (await pool.query("SELECT id, email, client_id, role, email_prefs FROM users WHERE id=$1", [Number(id)])).rows[0];
  return u ? { u, key, label: EMAIL_PREFS.find(p => p.key === key).label } : null;
}
app.get('/api/email-prefs/one-click', passwordResetRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).send('Try again in a moment.');
  try {
    const found = await oneClickPref(req);
    if (!found) return res.status(400).type('html').send(emailPrefPage('This link isn\'t valid', '<p>Open CAMS and use My email settings instead.</p>'));
    res.type('html').send(emailPrefPage('Stop these emails?', `<p>You'll stop getting <strong>${escapeHtml(found.label.toLowerCase())}</strong> emails at ${escapeHtml(found.u.email)}. Your other email settings stay as they are.</p><form method="post"><button type="submit">Turn off these emails</button></form>`));
  } catch (err) { res.status(500).send('Something went wrong.'); }
});
app.post('/api/email-prefs/one-click', passwordResetRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).send('Try again in a moment.');
  try {
    const found = await oneClickPref(req);
    if (!found) return res.status(400).type('html').send(emailPrefPage('This link isn\'t valid', '<p>Open CAMS and use My email settings instead.</p>'));
    const prefs = { ...emailPrefsOf(found.u), [found.key]: false };
    await pool.query('UPDATE users SET email_prefs=$1 WHERE id=$2', [JSON.stringify(prefs), found.u.id]);
    await logActivity(found.u.client_id, found.u.email, 'Updated', `Turned off "${found.label}" emails from an email link`);
    res.type('html').send(emailPrefPage('Done', `<p>You won't get <strong>${escapeHtml(found.label.toLowerCase())}</strong> emails any more.</p>`));
  } catch (err) { res.status(500).send('Something went wrong.'); }
});

// ---- "What's your name?" (FEAT-008) ----
// Asked once of client users who have no name yet, before the dashboard.
app.put('/api/me/name', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Client accounts only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const named = readPersonName(req.body);
  if (named.error) return res.status(400).json({ error: named.error });
  try {
    await pool.query('UPDATE users SET first_name=$1,last_name=$2 WHERE id=$3', [named.first_name, named.last_name, req.user.id]);
    await logActivity(req.user.client_id, req.user.email, 'Updated', 'Added their name');
    res.json({ success: true, first_name: named.first_name, last_name: named.last_name, name: named.first_name + ' ' + named.last_name });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- First-login walkthrough ----
// Client users (client_admin / client_user) see it until onboarded_at is set.
function onboardingRequired(u) {
  return (u.role === 'client_admin' || u.role === 'client_user') && !u.onboarded_at;
}

// Staff aren't in the users table, so their walkthroughs are recorded in
// staff_onboarding, once per person per app ('dashboard' or 'field'). No row
// means not done yet, so every existing staff member sees it once. The shared
// technician login is one person here; the dashboard and field app also keep
// a per-device record so each phone using it shows the walkthrough once.
const STAFF_ONBOARDING_SCHEMA = `CREATE TABLE IF NOT EXISTS staff_onboarding (
  staff_key TEXT NOT NULL,
  app TEXT NOT NULL CHECK (app IN ('dashboard', 'field')),
  completed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (staff_key, app)
)`;
const ONBOARDING_APPS = ['dashboard', 'field'];

// Microsoft sign-ins by email; the password admin by username; the shared
// technician login as one record. null for anyone else.
function staffOnboardingKey(user) {
  if (user.role === 'technician') return 'technician';
  if (user.role !== 'admin') return null;
  return user.email ? 'ms:' + String(user.email).toLowerCase() : 'admin:' + (user.username || user.id);
}

// GET /api/onboarding?app=dashboard|field → { required }.
app.get('/api/onboarding', authMiddleware, async (req, res) => {
  const appName = req.query.app || 'dashboard';
  if (!ONBOARDING_APPS.includes(appName)) return res.status(400).json({ error: "app must be 'dashboard' or 'field'" });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    if (isClientAccount(req)) {
      if (appName !== 'dashboard') return res.json({ required: false });
      const me = await pool.query('SELECT * FROM users WHERE id=$1', [req.user.id]);
      return res.json({ required: onboardingRequired(me.rows[0] || req.user) });
    }
    const key = staffOnboardingKey(req.user);
    if (!key) return res.json({ required: false });
    const done = await pool.query('SELECT 1 FROM staff_onboarding WHERE staff_key=$1 AND app=$2', [key, appName]);
    res.json({ required: !done.rows.length });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/onboarding/complete', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (!req.body || req.body.acknowledged !== true) return res.status(400).json({ error: 'Please confirm you understand how to use CAMS (acknowledged: true).' });
  if (!isClientAccount(req)) {
    const key = staffOnboardingKey(req.user);
    if (!key) return res.status(403).json({ error: 'Not authorized' });
    const appName = req.body.app || 'dashboard';
    if (!ONBOARDING_APPS.includes(appName)) return res.status(400).json({ error: "app must be 'dashboard' or 'field'" });
    try {
      // Only the first completion is recorded (and logged).
      const result = await pool.query('INSERT INTO staff_onboarding (staff_key, app) VALUES ($1, $2) ON CONFLICT DO NOTHING', [key, appName]);
      if (result.rowCount) await logActivity(1, req.user.username || req.user.email || key, 'Onboarding', 'Completed ' + (appName === 'field' ? 'field app' : 'CAMS') + ' walkthrough');
      return res.json({ success: true });
    } catch (err) { return res.status(500).json({ error: err.message }); }
  }
  try {
    // Only the first completion sets the time (and is logged).
    const result = await pool.query('UPDATE users SET onboarded_at=CURRENT_TIMESTAMP WHERE id=$1 AND onboarded_at IS NULL', [req.user.id]);
    if (result.rowCount) await logActivity(req.user.client_id, req.user.email, 'Onboarding', 'Completed CAMS walkthrough');
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/users/:id/reset-onboarding', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1 || id > 2147483647) return res.status(404).json({ error: 'User not found' });
  try {
    const result = await pool.query('UPDATE users SET onboarded_at=NULL WHERE id=$1 RETURNING email,client_id', [id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'User not found' });
    await logActivity(result.rows[0].client_id, req.user.username, 'Onboarding', `Walkthrough reset for ${result.rows[0].email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Client logos are PNG data URLs made by the dashboard's logo processing.
// INT-7: a light and a dark version of the full logo and of the icon.
const CLIENT_LOGO_MAX_BYTES = 400 * 1024;
const LOGO_FIELDS = ['logo_url', 'logo_full_url', 'logo_dark_url', 'logo_full_dark_url'];
// Returns an error message, or null when every logo field present is
// empty/null or a PNG data URL of at most 400 KB.
function invalidClientLogo(body) {
  for (const key of LOGO_FIELDS) {
    const v = body[key];
    if (v == null || v === '') continue;
    const m = typeof v === 'string' && v.match(/^data:image\/png;base64,([A-Za-z0-9+/]+={0,2})$/);
    if (!m) return `${key} must be a PNG image (data:image/png;base64,…).`;
    const bytes = Math.floor(m[1].length * 3 / 4) - (m[1].endsWith('==') ? 2 : m[1].endsWith('=') ? 1 : 0);
    if (bytes > CLIENT_LOGO_MAX_BYTES) return `${key} is too large — logos must be at most 400 KB.`;
  }
  if (body.logo_display !== undefined && body.logo_display !== null && !cleanLogoDisplay(body.logo_display)) return 'logo_display is not valid.';
  return null;
}

// INT-7: how each logo shows per theme, { full: { light, dark }, icon: { light, dark } }, each
// { mode, color? }. original = as uploaded; dark = the dark-theme file (dark only); invert; recolour
// = one colour, keeping shape and transparency; backing = the original on a rounded backing colour.
// Applied when shown; the files are never changed. Returns the cleaned value, or null if invalid.
const LOGO_MODES = ['original', 'dark', 'invert', 'recolour', 'backing'];
function cleanLogoDisplay(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const out = {};
  for (const kind of ['full', 'icon']) {
    if (v[kind] === undefined) continue;
    if (!v[kind] || typeof v[kind] !== 'object') return null;
    out[kind] = {};
    for (const theme of ['light', 'dark']) {
      const d = v[kind][theme];
      if (d === undefined || d === null) continue;
      if (typeof d !== 'object' || !LOGO_MODES.includes(d.mode) || (theme === 'light' && d.mode === 'dark')) return null;
      if (d.color !== undefined && d.color !== null && !/^#[0-9a-fA-F]{6}$/.test(String(d.color))) return null;
      out[kind][theme] = { mode: d.mode, ...((d.mode === 'recolour' || d.mode === 'backing') && d.color ? { color: String(d.color).toLowerCase() } : {}) };
    }
  }
  return out;
}

// The logo set EEST and CAMS keep in step (latest change wins, on logos_updated_at).
const LOGO_SYNC_KEYS = { full: 'logo_full_url', full_dark: 'logo_full_dark_url', icon: 'logo_url', icon_dark: 'logo_dark_url' };
// INT-17: client logos that are still files in this repo (logo-<slug>.png icon, logo-<slug>full.png
// full; slug = the name lower-cased, letters and digits only). Once, each client's files are found by
// its current name (its code since INT-9), its former names and its full name, and saved as its
// logos where it has none (the client's own uploads are never replaced). The stamp stays as it was,
// so a logo already set in Operations Center still wins there. The files stay in the repo. Every
// match, and any file that matched no client, goes on the activity log; then every linked client's
// logos are queued for Operations Center (retried until sent). logo-light.png is CAMS's own logo.
const REPO_LOGO_NOT_CLIENTS = new Set(['light']);
const logoSlug = n => String(n || '').toLowerCase().replace(/[^a-z0-9]/g, '');
async function clientFormerNames() {
  const renames = (await pool.query("SELECT detail FROM activity_log WHERE detail LIKE 'Client % renamed to %' ORDER BY created_at, id")).rows
    .map(r => /^Client (.+) renamed to (.+)$/.exec(r.detail)).filter(Boolean).map(m => ({ from: m[1], to: m[2] }));
  return name => {
    const out = [];
    let cur = name;
    for (let i = renames.length - 1; i >= 0 && out.length < 20; i--) if (renames[i].to === cur && !out.includes(renames[i].from) && renames[i].from !== name) { out.unshift(renames[i].from); cur = renames[i].from; }
    return out;
  };
}
async function moveRepoLogosToDb() {
  if (!dbConnected) return null;
  // The table is also made with the camera login columns, which may not have run yet.
  await pool.query('CREATE TABLE IF NOT EXISTS one_time_steps (name TEXT PRIMARY KEY, ran_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP)');
  const claim = await pool.query("INSERT INTO one_time_steps (name) VALUES ('int17_repo_logos') ON CONFLICT (name) DO NOTHING RETURNING name");
  if (!claim.rowCount) return null;
  const files = fs.readdirSync(__dirname).filter(f => /^logo-[a-z0-9]+\.png$/.test(f));
  const read = f => { try { const b = fs.readFileSync(path.join(__dirname, f)); return b.length <= CLIENT_LOGO_MAX_BYTES ? 'data:image/png;base64,' + b.toString('base64') : null; } catch { return null; } };
  const formerOf = await clientFormerNames();
  const clients = (await pool.query('SELECT id, name, full_name, logo_url, logo_full_url FROM clients ORDER BY LOWER(name)')).rows;
  const used = new Set(), matches = [];
  for (const c of clients) {
    const slugs = [...new Set([c.name, ...formerOf(c.name).reverse(), c.full_name].map(logoSlug).filter(Boolean))];
    const pick = suffix => { for (const sl of slugs) { const f = 'logo-' + sl + suffix + '.png'; if (files.includes(f)) return f; } return null; };
    const iconFile = pick(''), fullFile = pick('full');
    [iconFile, fullFile].filter(Boolean).forEach(f => used.add(f));
    const sets = [], params = [c.id], took = [];
    if (iconFile && !c.logo_url) { const d = read(iconFile); if (d) { params.push(d); sets.push('logo_url=$' + params.length); took.push(iconFile); } }
    if (fullFile && !c.logo_full_url) { const d = read(fullFile); if (d) { params.push(d); sets.push('logo_full_url=$' + params.length); took.push(fullFile); } }
    if (!sets.length) continue;
    await pool.query('UPDATE clients SET ' + sets.join(', ') + ' WHERE id=$1', params);
    matches.push(c.name + ': ' + took.join(', '));
    await logActivity(c.id, 'CAMS', 'Updated', 'Client ' + c.name + ' logos saved from the repo files ' + took.join(', ') + ' (INT-17)');
  }
  const unmatched = files.filter(f => !used.has(f) && !REPO_LOGO_NOT_CLIENTS.has(f.slice(5, -4)));
  const linked = (await pool.query('SELECT id FROM clients WHERE eest_client_id IS NOT NULL')).rows;
  for (const c of linked) queueEest('client-logos', c.id);
  const summary = 'INT-17 logos: ' + (matches.length ? 'saved ' + matches.join('; ') : 'no repo logo files needed saving') + '. ' +
    (unmatched.length ? 'Matched no client: ' + unmatched.join(', ') + '.' : 'Every client logo file matched a client.') +
    ' Logos of ' + linked.length + ' linked client' + (linked.length === 1 ? '' : 's') + ' queued for Operations Center.';
  await logActivity(1, 'CAMS', 'Updated', summary);
  console.log('✅ ' + summary);
  return { matches, unmatched, queued: linked.length };
}
const clientLogosOut = r => ({
  ...Object.fromEntries(Object.entries(LOGO_SYNC_KEYS).map(([k, col]) => [k, r[col] || null])),
  display: r.logo_display || null,
  updated_at: r.logos_updated_at ? new Date(r.logos_updated_at).toISOString() : null,
});
// Applies a logo set from EEST when it's newer than CAMS's. Returns true if applied.
async function applyEestLogos(db, clientId, logos) {
  if (!logos || typeof logos !== 'object') return false;
  const at = logos.updated_at ? new Date(logos.updated_at) : null;
  if (!at || Number.isNaN(at.getTime())) return false;
  const body = Object.fromEntries(Object.entries(LOGO_SYNC_KEYS).map(([k, col]) => [col, logos[k] || null]));
  if (invalidClientLogo(body)) return false;
  const display = logos.display ? cleanLogoDisplay(logos.display) : null;
  const r = await db.query(
    `UPDATE clients SET logo_full_url=$2, logo_full_dark_url=$3, logo_url=$4, logo_dark_url=$5, logo_display=$6, logos_updated_at=$7
     WHERE id=$1 AND (logos_updated_at IS NULL OR logos_updated_at < $7)`,
    [clientId, body.logo_full_url, body.logo_full_dark_url, body.logo_url, body.logo_dark_url, display ? JSON.stringify(display) : null, at]);
  return r.rowCount > 0;
}

// FEAT-016: Operations Center owns clients. The CAMS app cannot add, edit or delete them; they arrive
// and change through the integration (PUT /api/integrations/eest/clients/:id), which is separate.
const CLIENTS_MANAGED_IN_EEST = 'Clients are managed in Operations Center';
app.post('/api/clients', authMiddleware, (req, res) => res.status(403).json({ error: CLIENTS_MANAGED_IN_EEST }));
app.put('/api/clients/:name', authMiddleware, (req, res) => res.status(403).json({ error: CLIENTS_MANAGED_IN_EEST }));
app.delete('/api/clients/:name', authMiddleware, (req, res) => res.status(403).json({ error: CLIENTS_MANAGED_IN_EEST }));

// ============================================================
// CLIENT USER ACCOUNTS (per-person client logins)
// ============================================================
// Two roles: client_admin ("main user", sees their whole client, manages
// their own client's sub-users via My Team) and client_user ("sub-user",
// scoped to whichever zones their client_admin assigned them). Both are
// read-only for asset data (see blockAssetEdit above). Requires
// migrations/001_client_user_accounts.sql to have been run against the
// database — the routes below will error until then.

const INVITE_EXPIRY_DAYS = 7;

function generateInviteToken() {
  const token = crypto.randomBytes(32).toString('hex');
  const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
  return { token, tokenHash };
}

async function sendInviteEmail(email, token, clientName, role) {
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  const acceptLink = `${appUrl}/accept-invite.html?token=${token}`;
  const roleLabel = role === 'client_admin' ? 'main user' : 'team member';
  const body = `<h2>You've been invited to CAMS</h2><p>You've been added as a ${roleLabel} for <strong>${clientName}</strong> on E-Tech's Client Asset Management System.</p><p><a href="${acceptLink}">Click here to set your password and activate your account</a></p><p>This link expires in ${INVITE_EXPIRY_DAYS} days.</p><hr><p style="color:#888;font-size:12px;">If you weren't expecting this invite, you can ignore this email.</p>`;
  const graphToken = await getValidGraphToken();
  if (!graphToken) {
    console.error('Cannot send invite email — no Graph token available for the shared mailbox');
    return false;
  }
  return sendEmailNotification(email, `[CAMS] You're invited — ${clientName}`, body, `Bearer ${graphToken}`);
}

// ---- Zones ----
// A real table purely to drive per-zone permissions — it does not replace
// the free-text `zone` field already on every asset row. Membership is
// matched by name against that field, not a foreign key.

app.get('/api/zones', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  const clientId = req.user.role === 'admin' ? req.query.client_id : req.user.client_id;
  if (!clientId) return res.status(400).json({ error: 'client_id required' });
  try {
    const result = await pool.query('SELECT id,name FROM zones WHERE client_id=$1 ORDER BY name', [clientId]);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Suggests zone names already in use across a client's assets, so a
// client_admin (or E-Tech admin) populating the zones table for the first
// time doesn't have to retype names by hand.
app.get('/api/zones/discover', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  const clientId = req.user.role === 'admin' ? req.query.client_id : req.user.client_id;
  if (!clientId) return res.status(400).json({ error: 'client_id required' });
  try {
    const tables = ['cameras', 'doors', 'servers', 'switches', 'storage', 'intrusion', 'stations', 'monitors', 'other_equipment', 'software'];
    const unionQuery = tables.map(t => `SELECT DISTINCT zone FROM ${t} WHERE client_id=$1 AND zone IS NOT NULL AND zone <> ''`).join(' UNION ');
    const result = await pool.query(unionQuery, [clientId]);
    res.json(result.rows.map(r => r.zone).sort());
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/zones', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin' && req.user.role !== 'client_admin') return res.status(403).json({ error: 'Not authorized' });
  const clientId = req.user.role === 'admin' ? req.body.client_id : req.user.client_id;
  const name = siteNameCase(typeof req.body.name === 'string' ? req.body.name.slice(0, 100) : '');
  if (!clientId || !name) return res.status(400).json({ error: 'client_id and name required' });
  try {
    const result = await pool.query('INSERT INTO zones (client_id,name) VALUES ($1,$2) ON CONFLICT (client_id,name) DO NOTHING RETURNING *', [clientId, name]);
    // INT-21: a site added from its assets' zone ("main warehouse") keeps them as "Main warehouse".
    const typed = String(req.body.name).trim();
    if (result.rows[0] && typed !== name) for (const t of [...EEST_ZONE_TABLES, 'other_equipment', 'software']) await pool.query(`UPDATE ${t} SET zone=$1 WHERE client_id=$2 AND zone=$3`, [name, clientId, typed]);
    // A new zone becomes a site in EEST (INT-1).
    if (result.rows[0]) queueEest('zone', result.rows[0].id);
    res.json(result.rows[0] || { client_id: clientId, name });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/zones/:id', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  if (req.user.role !== 'admin' && req.user.role !== 'client_admin') return res.status(403).json({ error: 'Not authorized' });
  try {
    const zone = await pool.query('SELECT client_id FROM zones WHERE id=$1', [req.params.id]);
    if (!zone.rows[0]) return res.status(404).json({ error: 'Site not found' });
    if (req.user.role === 'client_admin' && zone.rows[0].client_id !== req.user.client_id) return res.status(403).json({ error: 'Not authorized' });
    await pool.query('DELETE FROM zones WHERE id=$1', [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Invite accept flow (public — the invite token itself is the credential) ----

app.get('/api/auth/invite/:token', inviteRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
  try {
    const result = await pool.query(
      `SELECT i.email, i.role, i.expires_at, i.used_at, i.first_name, i.last_name, c.name AS client_name
       FROM invites i JOIN clients c ON c.id = i.client_id WHERE i.token_hash=$1`,
      [tokenHash]
    );
    const invite = result.rows[0];
    if (!invite) return res.status(404).json({ error: 'Invite not found' });
    if (invite.used_at) return res.status(410).json({ error: 'This invite has already been used' });
    if (new Date(invite.expires_at) < new Date()) return res.status(410).json({ error: 'This invite has expired' });
    res.json({ email: invite.email, role: invite.role, client_name: invite.client_name, first_name: invite.first_name || '', last_name: invite.last_name || '' });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/auth/invite/:token/accept', inviteRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { password } = req.body;
  if (!password || password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  const tokenHash = crypto.createHash('sha256').update(req.params.token).digest('hex');
  try {
    const result = await pool.query('SELECT * FROM invites WHERE token_hash=$1', [tokenHash]);
    const invite = result.rows[0];
    if (!invite) return res.status(404).json({ error: 'Invite not found' });
    if (invite.used_at) return res.status(410).json({ error: 'This invite has already been used' });
    if (new Date(invite.expires_at) < new Date()) return res.status(410).json({ error: 'This invite has expired' });

    // The name the invite was sent with, as corrected on the accept page.
    const named = readPersonName({ first_name: req.body.first_name ?? invite.first_name ?? '', last_name: req.body.last_name ?? invite.last_name ?? '' });
    if (named.error) return res.status(400).json({ error: named.error });
    const passwordHash = await bcrypt.hash(password, 12);
    const existing = await pool.query('SELECT id FROM users WHERE email=$1', [invite.email]);
    let userId;
    if (existing.rows[0]) {
      userId = existing.rows[0].id;
      await pool.query('UPDATE users SET password_hash=$1,status=$2,role=$3,client_id=$4,first_name=$6,last_name=$7 WHERE id=$5', [passwordHash, 'active', invite.role, invite.client_id, userId, named.first_name, named.last_name]);
    } else {
      const inserted = await pool.query(
        'INSERT INTO users (client_id,email,password_hash,role,invited_by,status,first_name,last_name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id',
        [invite.client_id, invite.email, passwordHash, invite.role, invite.invited_by, 'active', named.first_name, named.last_name]
      );
      userId = inserted.rows[0].id;
    }
    if (invite.role === 'client_user' && invite.zone_ids && invite.zone_ids.length) {
      for (const zoneId of invite.zone_ids) {
        await pool.query('INSERT INTO user_zone_access (user_id,zone_id) VALUES ($1,$2) ON CONFLICT DO NOTHING', [userId, zoneId]);
      }
    }
    await pool.query('UPDATE invites SET used_at=CURRENT_TIMESTAMP WHERE id=$1', [invite.id]);
    await logActivity(invite.client_id, named.first_name + ' ' + named.last_name, 'Account activated', `${invite.role === 'client_admin' ? 'Client admin' : 'Client user'} account activated from invite`);

    const activated = await pool.query('SELECT * FROM users WHERE id=$1', [userId]);
    // FEAT-013: a new client admin (or a user whose team requires it) sets up two-factor sign-in now.
    if (await startTwoFactor(req, res, activated.rows[0], 'login')) return;
    const token = jwt.sign({ id: userId, role: invite.role }, process.env.JWT_SECRET, { expiresIn: '42d' });
    const clientName = await getClientNameById(invite.client_id);
    res.json({ token, onboarding_required: onboardingRequired(activated.rows[0]), name_required: false, user: { id: userId, username: invite.email, email: invite.email, first_name: named.first_name, last_name: named.last_name, name: named.first_name + ' ' + named.last_name, client_id: invite.client_id, client_name: clientName, role: invite.role, photo_url: null } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Forgot password (client accounts) ----
// Same token scheme as invites: the email carries a random token, only its
// SHA-256 is stored. A link lasts an hour and works once; asking again
// replaces any earlier unused link. Resetting signs out older sessions (see
// loadFreshUserPermissions).

const PASSWORD_RESET_MINUTES = 60;
const FORGOT_PASSWORD_MESSAGE = 'If that email has a CAMS account, a reset link is on its way.';

async function sendPasswordResetEmail(user) {
  const { token, tokenHash } = generateInviteToken();
  const expiresAt = new Date(Date.now() + PASSWORD_RESET_MINUTES * 60 * 1000);
  await pool.query('DELETE FROM password_resets WHERE user_id=$1 AND used_at IS NULL', [user.id]);
  await pool.query('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES ($1, $2, $3)', [user.id, tokenHash, expiresAt]);
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  const link = `${appUrl}/reset-password.html?token=${token}`;
  const expiry = expiresAt.toLocaleString('en-GB', { timeZone: 'America/Jamaica', day: 'numeric', month: 'long', year: 'numeric', hour: 'numeric', minute: '2-digit', hour12: true });
  const body = `<h2>Reset your CAMS password</h2><p>Someone asked to reset the password for <strong>${escapeHtml(user.email)}</strong> on E-Tech's Client Asset Management System.</p><p><a href="${escapeHtml(link)}">Click here to choose a new password</a></p><p>This link expires in 1 hour (${escapeHtml(expiry)}, Jamaica time) and works once.</p><hr><p style="color:#888;font-size:12px;">If you didn't ask for this, ignore this email. Your password won't change.</p>`;
  const graphToken = await getValidGraphToken();
  if (!graphToken) {
    console.error('Cannot send password reset email — no Graph token available for the shared mailbox');
    return false;
  }
  return sendEmailNotification(user.email, '[CAMS] Reset your password', body, `Bearer ${graphToken}`);
}

// Returns { reset } or { status, error } for a reset link token.
async function findPasswordReset(token) {
  const tokenHash = crypto.createHash('sha256').update(String(token)).digest('hex');
  const result = await pool.query(
    `SELECT r.id, r.user_id, r.expires_at, r.used_at, u.email, u.role, u.client_id, u.status
     FROM password_resets r JOIN users u ON u.id = r.user_id WHERE r.token_hash=$1`,
    [tokenHash]
  );
  const reset = result.rows[0];
  if (!reset) return { status: 404, error: 'This reset link was not found. Ask for a new one from the sign-in page.' };
  if (reset.used_at) return { status: 410, error: 'This reset link has already been used. Ask for a new one from the sign-in page.' };
  if (new Date(reset.expires_at) < new Date() || reset.status !== 'active') return { status: 410, error: 'This reset link has expired. Ask for a new one from the sign-in page.' };
  return { reset };
}

// Always the same answer, sent before any lookup, so it never reveals
// whether an email has an account.
app.post('/api/auth/forgot-password', passwordResetRateLimit, async (req, res) => {
  const email = typeof req.body?.email === 'string' ? req.body.email.trim().toLowerCase() : '';
  res.json({ message: FORGOT_PASSWORD_MESSAGE });
  if (!dbConnected || !EMAIL_ADDRESS_RE.test(email)) return;
  try {
    const result = await pool.query("SELECT id, email, client_id FROM users WHERE LOWER(email)=$1 AND status='active'", [email]);
    if (!result.rows[0]) return;
    await sendPasswordResetEmail(result.rows[0]);
    await logActivity(result.rows[0].client_id, result.rows[0].email, 'Password reset', 'Password reset link requested');
  } catch (err) {
    console.error('Forgot password failed:', err.message);
  }
});

app.get('/api/auth/reset-password/:token', passwordResetRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const found = await findPasswordReset(req.params.token);
    if (found.error) return res.status(found.status).json({ error: found.error });
    res.json({ email: found.reset.email });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/auth/reset-password/:token', passwordResetRateLimit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { password } = req.body || {};
  if (typeof password !== 'string' || password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  try {
    const found = await findPasswordReset(req.params.token);
    if (found.error) return res.status(found.status).json({ error: found.error });
    const reset = found.reset;
    // Claim the link first so two submissions can't both use it.
    const claim = await pool.query('UPDATE password_resets SET used_at=CURRENT_TIMESTAMP WHERE id=$1 AND used_at IS NULL RETURNING id', [reset.id]);
    if (!claim.rowCount) return res.status(410).json({ error: 'This reset link has already been used. Ask for a new one from the sign-in page.' });
    const passwordHash = await bcrypt.hash(password, 12);
    // Whole seconds, because JWT iat is in seconds: the session issued below
    // is not older than this, so it stays signed in.
    const changedAt = new Date(Math.floor(Date.now() / 1000) * 1000);
    // FEAT-013: a new password also ends every trusted device.
    await pool.query('UPDATE users SET password_hash=$1, password_changed_at=$2, twofa_trust_epoch = COALESCE(twofa_trust_epoch, 0) + 1 WHERE id=$3', [passwordHash, changedAt, reset.user_id]);
    await pool.query('DELETE FROM password_resets WHERE user_id=$1 AND used_at IS NULL', [reset.user_id]);
    await logActivity(reset.client_id, reset.email, 'Password reset', 'Password changed with a reset link');
    // FEAT-013: a reset never skips two-factor sign-in.
    const resetUser = (await pool.query('SELECT * FROM users WHERE id=$1', [reset.user_id])).rows[0];
    if (resetUser && await startTwoFactor(req, res, resetUser, 'login')) return;

    const token = jwt.sign({ id: reset.user_id, role: reset.role }, process.env.JWT_SECRET, { expiresIn: '42d' });
    const clientName = await getClientNameById(reset.client_id);
    const user = await pool.query('SELECT * FROM users WHERE id=$1', [reset.user_id]);
    res.json({ token, onboarding_required: onboardingRequired(user.rows[0]), user: { id: reset.user_id, username: reset.email, email: reset.email, client_id: reset.client_id, client_name: clientName, role: reset.role, photo_url: null } });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/users/:id/send-password-reset', authMiddleware, requireAdmin, async (req, res) => {
  const id = parseReportId(req.params.id);
  if (!id) return res.status(404).json({ error: 'User not found' });
  try {
    const result = await pool.query('SELECT id, email, client_id, status FROM users WHERE id=$1', [id]);
    const u = result.rows[0];
    if (!u) return res.status(404).json({ error: 'User not found' });
    if (u.status !== 'active') return res.status(400).json({ error: 'Only active users can be sent a password reset.' });
    if (!(await sendPasswordResetEmail(u))) return res.status(502).json({ error: "Couldn't send the email — check the support mailbox connection." });
    await logActivity(u.client_id, req.user.username, 'Password reset', `Sent a password reset link to ${u.email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- E-Tech admin "Users" panel — cross-client ----

app.get('/api/users', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.json([]);
  // ?client_id= narrows both lists to one client (EEST's Portal users tab, INT-8).
  const onlyClient = /^\d+$/.test(String(req.query.client_id || '')) ? Number(req.query.client_id) : null;
  try {
    const users = await pool.query(
      `SELECT u.id,u.email,u.first_name,u.last_name,u.role,u.status,u.created_at,u.onboarded_at,u.client_id,c.name AS client_name,u.twofa_method,
              COALESCE(array_agg(z.name) FILTER (WHERE z.name IS NOT NULL), '{}') AS zones
       FROM users u
       JOIN clients c ON c.id = u.client_id
       LEFT JOIN user_zone_access uza ON uza.user_id = u.id
       LEFT JOIN zones z ON z.id = uza.zone_id
       WHERE ($1::int IS NULL OR u.client_id = $1)
       GROUP BY u.id, c.name ORDER BY LOWER(c.name), u.email`, [onlyClient]
    );
    const invites = await pool.query(
      `SELECT i.id,i.email,i.first_name,i.last_name,i.role,i.client_id,c.name AS client_name,i.expires_at,i.created_at,
              (SELECT COALESCE(array_agg(z.name ORDER BY z.name), '{}') FROM zones z WHERE z.id = ANY(i.zone_ids)) AS zones
       FROM invites i JOIN clients c ON c.id = i.client_id WHERE i.used_at IS NULL AND i.expires_at > CURRENT_TIMESTAMP AND ($1::int IS NULL OR i.client_id = $1) ORDER BY LOWER(c.name), i.email`, [onlyClient]
    );
    res.json({ users: users.rows, invites: invites.rows });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/users/invite', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { email, client_id, role } = req.body;
  if (!email || !client_id || !['client_admin', 'client_user'].includes(role)) {
    return res.status(400).json({ error: 'email, client_id, and role (client_admin|client_user) required' });
  }
  const named = readPersonName(req.body);
  if (named.error) return res.status(400).json({ error: named.error });
  try {
    const client = await pool.query('SELECT name FROM clients WHERE id=$1', [client_id]);
    if (!client.rows[0]) return res.status(404).json({ error: 'Client not found' });
    // Zones for a client user (optional), only that client's own.
    let zoneIds = [];
    if (role === 'client_user' && Array.isArray(req.body.zone_ids) && req.body.zone_ids.length) {
      const wanted = req.body.zone_ids.map(Number).filter(n => Number.isInteger(n) && n > 0);
      zoneIds = (await pool.query('SELECT id FROM zones WHERE client_id=$1 AND id = ANY($2::int[])', [client_id, wanted])).rows.map(r => r.id);
    }
    const { token, tokenHash } = generateInviteToken();
    const expiresAt = new Date(Date.now() + INVITE_EXPIRY_DAYS * 24 * 60 * 60 * 1000);
    await pool.query(
      'INSERT INTO invites (email,client_id,role,invited_by,token_hash,expires_at,first_name,last_name,zone_ids) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)',
      [email.toLowerCase(), client_id, role, req.user.username, tokenHash, expiresAt, named.first_name, named.last_name, zoneIds]
    );
    await sendInviteEmail(email, token, client.rows[0].name, role);
    await logActivity(client_id, req.user.username, 'Invited', `Invited ${named.first_name} ${named.last_name} (${email}) as ${role} for ${client.rows[0].name}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/users/:id/status', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { status } = req.body;
  if (!['active', 'disabled'].includes(status)) return res.status(400).json({ error: 'status must be active or disabled' });
  try {
    const result = await pool.query('UPDATE users SET status=$1 WHERE id=$2 RETURNING email,client_id', [status, req.params.id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'User not found' });
    await logActivity(result.rows[0].client_id, req.user.username, 'Updated', `${result.rows[0].email} ${status === 'disabled' ? 'disabled' : 're-enabled'}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/users/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const result = await pool.query('DELETE FROM users WHERE id=$1 RETURNING email,client_id', [req.params.id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'User not found' });
    await logActivity(result.rows[0].client_id, req.user.username, 'Deleted', `Removed user ${result.rows[0].email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/invites/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const result = await pool.query('DELETE FROM invites WHERE id=$1 AND used_at IS NULL RETURNING email,client_id', [req.params.id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Invite not found' });
    await logActivity(result.rows[0].client_id, req.user.username, 'Deleted', `Revoked invite for ${result.rows[0].email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Resend a pending invite (INT-8): a new link, valid another INVITE_EXPIRY_DAYS
// days; the old link stops working.
app.post('/api/invites/:id/resend', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const invite = (await pool.query('SELECT i.*, c.name AS client_name FROM invites i JOIN clients c ON c.id = i.client_id WHERE i.id=$1 AND i.used_at IS NULL', [req.params.id])).rows[0];
    if (!invite) return res.status(404).json({ error: 'Invite not found' });
    const { token, tokenHash } = generateInviteToken();
    const expiresAt = new Date(Date.now() + INVITE_EXPIRY_DAYS * 24 * 60 * 60 * 1000);
    // The new link replaces the old one only once the email has gone.
    if (!(await sendInviteEmail(invite.email, token, invite.client_name, invite.role))) return res.status(502).json({ error: "Couldn't send the email — check the support mailbox connection." });
    await pool.query('UPDATE invites SET token_hash=$1, expires_at=$2 WHERE id=$3', [tokenHash, expiresAt, invite.id]);
    await logActivity(invite.client_id, req.user.username, 'Invited', `Resent the invite to ${invite.email}`);
    res.json({ success: true, expires_at: expiresAt });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---- Client-side "My Team" panel — client_admin manages their own client's sub-users ----

app.get('/api/my-team', authMiddleware, async (req, res) => {
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Client admin only' });
  if (!dbConnected) return res.json({ users: [], invites: [] });
  try {
    const users = await pool.query(
      `SELECT u.id,u.email,u.first_name,u.last_name,u.role,u.status,u.created_at,u.email_prefs,u.twofa_method,
              COALESCE(array_agg(z.name) FILTER (WHERE z.name IS NOT NULL), '{}') AS zones
       FROM users u
       LEFT JOIN user_zone_access uza ON uza.user_id = u.id
       LEFT JOIN zones z ON z.id = uza.zone_id
       WHERE u.client_id=$1 GROUP BY u.id ORDER BY u.email`,
      [req.user.client_id]
    );
    // Which emails each person gets (FEAT-010; shown, not changed, in My Team).
    for (const u of users.rows) { u.emails = emailPrefsOf(u); delete u.email_prefs; }
    const invites = await pool.query(
      `SELECT i.id,i.email,i.first_name,i.last_name,i.role,i.expires_at,i.created_at,
              COALESCE(array_agg(z.name) FILTER (WHERE z.name IS NOT NULL), '{}') AS zones
       FROM invites i
       LEFT JOIN zones z ON z.id = ANY(i.zone_ids)
       WHERE i.client_id=$1 AND i.used_at IS NULL AND i.expires_at > CURRENT_TIMESTAMP GROUP BY i.id ORDER BY i.email`,
      [req.user.client_id]
    );
    // FEAT-013: whether two-factor sign-in is required for every user.
    const req2fa = (await pool.query('SELECT require_2fa_users FROM clients WHERE id=$1', [req.user.client_id])).rows[0];
    res.json({ users: users.rows, invites: invites.rows, require_2fa_users: !!(req2fa && req2fa.require_2fa_users) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/my-team/invite', authMiddleware, async (req, res) => {
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Client admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { email, zone_ids } = req.body;
  if (!email) return res.status(400).json({ error: 'email required' });
  const named = readPersonName(req.body);
  if (named.error) return res.status(400).json({ error: named.error });
  try {
    const { token, tokenHash } = generateInviteToken();
    const expiresAt = new Date(Date.now() + INVITE_EXPIRY_DAYS * 24 * 60 * 60 * 1000);
    await pool.query(
      'INSERT INTO invites (email,client_id,role,invited_by,token_hash,zone_ids,expires_at,first_name,last_name) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)',
      [email.toLowerCase(), req.user.client_id, 'client_user', req.user.username, tokenHash, zone_ids || [], expiresAt, named.first_name, named.last_name]
    );
    const clientName = await getClientNameById(req.user.client_id);
    await sendInviteEmail(email, token, clientName, 'client_user');
    await logActivity(req.user.client_id, req.user.username, 'Invited', `Invited ${named.first_name} ${named.last_name} (${email}) to the team`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Also used by the E-Tech admin "Users" panel (admin can manage any
// client's zone assignments), not just My Team (client_admin, own client
// only) — same URL for both rather than a mirrored /api/users/:id/zones,
// since the only real difference is the ownership check below.
app.put('/api/my-team/:userId/zones', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin' && req.user.role !== 'client_admin') return res.status(403).json({ error: 'Not authorized' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { zone_ids } = req.body;
  try {
    const target = await pool.query('SELECT email,client_id,role FROM users WHERE id=$1', [req.params.userId]);
    if (!target.rows[0]) return res.status(404).json({ error: 'User not found' });
    if (req.user.role === 'client_admin' && target.rows[0].client_id !== req.user.client_id) return res.status(404).json({ error: 'User not found' });
    if (target.rows[0].role !== 'client_user') return res.status(400).json({ error: 'Only client users have site assignments' });
    await pool.query('DELETE FROM user_zone_access WHERE user_id=$1', [req.params.userId]);
    for (const zoneId of (zone_ids || [])) {
      await pool.query('INSERT INTO user_zone_access (user_id,zone_id) VALUES ($1,$2) ON CONFLICT DO NOTHING', [req.params.userId, zoneId]);
    }
    const logClientId = req.user.role === 'admin' ? target.rows[0].client_id : req.user.client_id;
    await logActivity(logClientId, req.user.username, 'Updated', `Site access updated for ${target.rows[0].email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// FEAT-008: correct a team member's name (client admins, own client; E-Tech admins, any client user).
app.put('/api/my-team/:userId/name', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin' && req.user.role !== 'client_admin') return res.status(403).json({ error: 'Not authorized' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const named = readPersonName(req.body);
  if (named.error) return res.status(400).json({ error: named.error });
  try {
    const target = (await pool.query('SELECT email,client_id,first_name,last_name FROM users WHERE id=$1', [req.params.userId])).rows[0];
    if (!target || (req.user.role === 'client_admin' && target.client_id !== req.user.client_id)) return res.status(404).json({ error: 'User not found' });
    await pool.query('UPDATE users SET first_name=$1,last_name=$2 WHERE id=$3', [named.first_name, named.last_name, req.params.userId]);
    await logActivity(target.client_id, req.user.username, 'Updated', `Name for ${target.email} set to ${named.first_name} ${named.last_name}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/my-team/:userId/status', authMiddleware, async (req, res) => {
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Client admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { status } = req.body;
  if (!['active', 'disabled'].includes(status)) return res.status(400).json({ error: 'status must be active or disabled' });
  try {
    const target = await pool.query('SELECT email,client_id FROM users WHERE id=$1', [req.params.userId]);
    if (!target.rows[0] || target.rows[0].client_id !== req.user.client_id) return res.status(404).json({ error: 'User not found' });
    await pool.query('UPDATE users SET status=$1 WHERE id=$2', [status, req.params.userId]);
    await logActivity(req.user.client_id, req.user.username, 'Updated', `${target.rows[0].email} ${status === 'disabled' ? 'disabled' : 're-enabled'}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/my-team/:userId', authMiddleware, async (req, res) => {
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Client admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const target = await pool.query('SELECT email,client_id FROM users WHERE id=$1', [req.params.userId]);
    if (!target.rows[0] || target.rows[0].client_id !== req.user.client_id) return res.status(404).json({ error: 'User not found' });
    await pool.query('DELETE FROM users WHERE id=$1', [req.params.userId]);
    await logActivity(req.user.client_id, req.user.username, 'Deleted', `Removed ${target.rows[0].email} from the team`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/my-team/invites/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'client_admin') return res.status(403).json({ error: 'Client admin only' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const result = await pool.query('DELETE FROM invites WHERE id=$1 AND client_id=$2 AND used_at IS NULL RETURNING email', [req.params.id, req.user.client_id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Invite not found' });
    await logActivity(req.user.client_id, req.user.username, 'Deleted', `Revoked invite for ${result.rows[0].email}`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// ACTIVITY LOG
// ============================================================

// A client user's entries (logged by email) show their name (FEAT-008).
const ACTIVITY_COLS = `a.id,a.client_id,COALESCE((SELECT NULLIF(TRIM(COALESCE(u.first_name,'') || ' ' || COALESCE(u.last_name,'')), '') FROM users u WHERE LOWER(u.email) = LOWER(a.username) LIMIT 1), a.username) AS username,a.action,a.detail,a.created_at`;
app.get('/api/activity-log', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const limit = parseInt(req.query.limit) || 100;
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const twentyFourHoursAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    // FEAT-014: the new kinds of entry (sign-in failures, two-factor, downloads) are for the
    // Activity page only, so this feed shows client logins what it always has.
    const query = clientId ? 
      `SELECT ${ACTIVITY_COLS} FROM activity_log a WHERE a.client_id=$1 AND a.created_at >= $2 AND a.action NOT IN ('2FA', 'Login failed', 'Locked out', 'Download') ORDER BY a.created_at DESC LIMIT $3` :
      `SELECT ${ACTIVITY_COLS} FROM activity_log a WHERE a.created_at >= $1 ORDER BY a.created_at DESC LIMIT $2`;
    const params = clientId ? [clientId, twentyFourHoursAgo, limit] : [twentyFourHoursAgo, limit];
    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (err) { res.json([]); }
});

// FEAT-014: the client admin's Activity page. Their own client's entries only, and only those
// made by their team (or E-Tech's changes to their team), from the last 12 months: never staff-only
// entries. ?type=signin|team|requests|projects|downloads|other &person=<user id>|etech &from &to
// (YYYY-MM-DD, Jamaica) &q=<search> &before=<id> (older page) &format=csv.
const ACTIVITY_TYPES = { signin: 'Sign-ins', team: 'Team', requests: 'Requests', projects: 'Projects', downloads: 'Downloads', other: 'Other' };
const ACTIVITY_PAGE = 200;
const ACTIVITY_WHO = `CASE WHEN a.actor_kind = 'client' THEN COALESCE(NULLIF(TRIM(COALESCE(u.first_name,'') || ' ' || COALESCE(u.last_name,'')), ''), u.email, a.username)
  WHEN a.username LIKE '%(via Operations Center)' THEN 'E-Tech via Operations Center' ELSE 'E-Tech' END`;
const dayParam = v => (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) && !isNaN(Date.parse(v)) ? v : null);
app.get('/api/activity', authMiddleware, async (req, res) => {
  if (!req.user || req.user.role !== 'client_admin') return res.status(403).json({ error: 'For client admins' });
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  try {
    const q = req.query, params = [req.user.client_id], where = ['a.client_id = $1', 'a.client_visible IS TRUE', "a.created_at >= NOW() - INTERVAL '12 months'"];
    const tz = d => `((($${d}::date)::timestamp AT TIME ZONE 'America/Jamaica') AT TIME ZONE current_setting('TimeZone'))`;
    if (ACTIVITY_TYPES[q.type]) { params.push(q.type); where.push(`a.category = $${params.length}`); }
    if (q.person === 'etech') where.push("a.actor_kind = 'etech'");
    else if (/^\d+$/.test(String(q.person || ''))) { params.push(Number(q.person)); where.push(`a.user_id = $${params.length} AND a.actor_kind = 'client'`); }
    if (dayParam(q.from)) { params.push(q.from); where.push(`a.created_at >= ${tz(params.length)}`); }
    if (dayParam(q.to)) { params.push(q.to); where.push(`a.created_at < ${tz(params.length)} + INTERVAL '1 day'`); }
    if (typeof q.q === 'string' && q.q.trim()) {
      params.push('%' + q.q.trim().slice(0, 100).replace(/[\\%_]/g, m => '\\' + m) + '%');
      where.push(`(a.detail ILIKE $${params.length} OR a.action ILIKE $${params.length} OR ${ACTIVITY_WHO} ILIKE $${params.length})`);
    }
    const csv = q.format === 'csv';
    if (!csv && /^\d+$/.test(String(q.before || ''))) { params.push(Number(q.before)); where.push(`a.id < $${params.length}`); }
    const rows = (await pool.query(
      `SELECT a.id, a.created_at, a.action, a.detail, a.category, a.actor_kind, ${ACTIVITY_WHO} AS who
       FROM activity_log a LEFT JOIN users u ON u.id = a.user_id AND u.client_id = a.client_id
       WHERE ${where.join(' AND ')} ORDER BY a.created_at DESC, a.id DESC LIMIT ${csv ? 50000 : ACTIVITY_PAGE + 1}`, params)).rows;
    // FEAT-019: where an entry came from (device, masked IP) is still recorded, for E-Tech, but
    // isn't sent to clients.
    const out = rows.slice(0, csv ? rows.length : ACTIVITY_PAGE).map(r => ({
      id: r.id, at: r.created_at, who: r.who, type: ACTIVITY_TYPES[r.category] || 'Other', what: r.detail || r.action,
    }));
    if (csv) {
      const when = new Intl.DateTimeFormat('en-GB', { timeZone: 'America/Jamaica', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
      await logActivity(req.user.client_id, req.user.email, 'Download', `Exported the activity log as CSV (${out.length} entr${out.length === 1 ? 'y' : 'ies'})`);
      // INT-22: "<code> - Activity log - <from> to <to>.csv" ("(filtered)" for a person, type or search).
      const from = dayParam(q.from) ? q.from : null, to = dayParam(q.to) ? q.to : null;
      const range = from ? `${from} to ${to || jamaicaDay()}` : (to ? `up to ${to}` : undefined);
      const filtered = !!(/^\d+$/.test(String(q.person || '')) || ACTIVITY_TYPES[q.type] || (typeof q.q === 'string' && q.q.trim()));
      return sendCsv(res, buildFileName({ client: await getClientNameById(req.user.client_id), what: 'Activity log', filtered, date: range, ext: 'csv' }),
        csvFile([['When (Jamaica)', 'Who', 'Type', 'What']].concat(out.map(r => [when.format(new Date(r.at)), r.who, r.type, r.what]))));
    }
    const people = (await pool.query(
      `SELECT id, COALESCE(NULLIF(TRIM(COALESCE(first_name,'') || ' ' || COALESCE(last_name,'')), ''), email) AS name FROM users
       WHERE client_id = $1 AND role IN ('client_admin','client_user') ORDER BY 2`, [req.user.client_id])).rows;
    res.json({ rows: out, more: rows.length > ACTIVITY_PAGE, people, types: ACTIVITY_TYPES });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/activity-log', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { action, detail } = req.body;
  const clientId = req.user.role === 'admin' ? 1 : req.user.client_id;
  try {
    await pool.query('INSERT INTO activity_log (client_id,username,action,detail) VALUES ($1,$2,$3,$4)', [clientId,req.user.username,action,detail]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// OUTLOOK — SHARED MAILBOX support@e-techsystemsja.com
// ============================================================

// The inbox uses the self-refreshing shared-mailbox token (graph_auth,
// connected via /api/admin/graph-auth/start), not req.user.msToken. The
// msToken in the CAMS JWT is a Microsoft access token that expires after
// about an hour, while the JWT lasts 42 days, so the inbox used to go
// stale until the person logged out and back in.
async function getGraphToken(req) {
  return await getValidGraphToken();
}

// Staff only. Clients must never reach the support inbox.
function requireStaff(req, res, next) {
  if (req.user.role !== 'admin' && req.user.role !== 'technician') return res.status(403).json({ error: 'Not authorized' });
  next();
}

const MAILBOX_DISCONNECTED = 'The support mailbox is disconnected — an admin needs to reconnect it.';

// Turns a failed Graph call into an honest response: disconnected (401/403),
// too slow (timeout or network error, so no response at all), or a
// Microsoft error.
function sendMailboxError(res, err, label) {
  const status = err.response?.status;
  console.error(label + ':', status || err.code || '', err.response?.data?.error?.message || err.message);
  if (status === 401 || status === 403) return res.status(503).json({ error: MAILBOX_DISCONNECTED });
  if (!err.response && (err.request || err.code)) return res.status(504).json({ error: 'The support mailbox took too long to respond — try again.' });
  res.status(502).json({ error: `Couldn't load the support mailbox (Microsoft error ${status || 'unknown'}).` });
}

app.get('/api/outlook/emails', authMiddleware, requireStaff, async (req, res) => {
  const graphToken = await getGraphToken(req);
  // No local `emails` fallback here: a broken connection should show as
  // broken, not as stale mail.
  if (!graphToken) {
    console.error('Outlook fetch: no Graph token available for the shared mailbox');
    return res.status(503).json({ error: MAILBOX_DISCONNECTED });
  }
  try {
    const folder = req.query.folder || 'inbox';
    // Replies to SR emails are filed first (FEAT-009), so the inbox shows only what needs a person.
    if (folder === 'inbox') await Promise.race([processSrReplies().catch(() => 0), new Promise(r => setTimeout(r, 8000))]);
    let endpoint;
    switch(folder) {
      case 'sent': endpoint = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/mailFolders/sentitems/messages`; break;
      case 'drafts': endpoint = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/mailFolders/drafts/messages`; break;
      case 'deleted': endpoint = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/mailFolders/deleteditems/messages`; break;
      default: endpoint = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/mailFolders/inbox/messages`;
    }
    const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
    const response = await axios.get(endpoint, {
      headers: { Authorization: `Bearer ${graphToken}` },
      timeout: 20000,
      params: {
        $top: 50,
        $orderby: 'receivedDateTime desc',
        $filter: `receivedDateTime ge ${thirtyDaysAgo}`,
        // No body: the list only needs the preview. Opening an email loads
        // the full body from /api/outlook/message/:id.
        $select: 'id,subject,from,toRecipients,receivedDateTime,bodyPreview,isRead,flag,hasAttachments,webLink,categories'
      }
    });
    const emails = response.data.value.map(msg => ({
      id: msg.id, sender: msg.from?.emailAddress?.name || 'Unknown', sender_email: msg.from?.emailAddress?.address || '',
      recipient: msg.toRecipients?.map(r => r.emailAddress?.name).join(', ') || '', subject: msg.subject || '(no subject)',
      body: msg.bodyPreview || '', is_read: msg.isRead, is_flagged: !!msg.flag?.flagStatus,
      folder: folder, created_at: msg.receivedDateTime, has_attachments: msg.hasAttachments, webLink: msg.webLink,
      sender_not_on_request: (msg.categories || []).includes(SR_SENDER_FLAG)
    }));
    res.json(emails);
  } catch (err) {
    sendMailboxError(res, err, 'Outlook fetch error');
  }
});

const INLINE_IMAGE_MAX_BYTES = 2 * 1024 * 1024;

// One message with its full body. Inline images (src="cid:...") are swapped
// for data: URLs so they show without the browser needing Graph access.
app.get('/api/outlook/message/:id', authMiddleware, requireStaff, async (req, res) => {
  const graphToken = await getGraphToken(req);
  if (!graphToken) {
    console.error('Outlook message: no Graph token available for the shared mailbox');
    return res.status(503).json({ error: MAILBOX_DISCONNECTED });
  }
  const messageUrl = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/messages/${encodeURIComponent(req.params.id)}`;
  const headers = { Authorization: `Bearer ${graphToken}` };
  try {
    const { data: msg } = await axios.get(messageUrl, {
      headers, timeout: 20000,
      params: { $select: 'id,subject,from,toRecipients,receivedDateTime,body,hasAttachments,webLink' }
    });
    let fullBody = msg.body?.content || '';
    if (/cid:/i.test(fullBody)) {
      // No $select: contentId and contentBytes only exist on fileAttachment,
      // and Graph rejects selecting them on the base attachment type.
      const { data: atts } = await axios.get(`${messageUrl}/attachments`, {
        headers, timeout: 20000,
        params: { $filter: 'isInline eq true' }
      });
      const stripCid = (cid) => cid.trim().replace(/^<|>$/g, '').toLowerCase();
      const images = {};
      for (const a of atts.value || []) {
        if (!a.contentId || !a.contentBytes) continue;
        if (Math.floor(a.contentBytes.length * 3 / 4) > INLINE_IMAGE_MAX_BYTES) continue; // decoded size
        images[stripCid(a.contentId)] = `data:${a.contentType || 'application/octet-stream'};base64,${a.contentBytes}`;
      }
      fullBody = fullBody.replace(/src\s*=\s*(["'])cid:([^"']+)\1/gi, (match, quote, cid) => {
        const dataUrl = images[stripCid(cid)];
        return dataUrl ? `src=${quote}${dataUrl}${quote}` : match;
      });
    }
    res.json({
      id: msg.id, subject: msg.subject || '(no subject)', sender: msg.from?.emailAddress?.name || 'Unknown',
      sender_email: msg.from?.emailAddress?.address || '', recipient: msg.toRecipients?.map(r => r.emailAddress?.name).join(', ') || '',
      created_at: msg.receivedDateTime, fullBody, has_attachments: msg.hasAttachments, webLink: msg.webLink
    });
  } catch (err) {
    sendMailboxError(res, err, 'Outlook message error');
  }
});

// ---- Composing from the support mailbox (new, reply, reply all, forward) ----
// The browser sends plain text. It is HTML-escaped here, line breaks become
// <br>, and the signature is added here from the signed-in user, so nothing
// typed can inject HTML and the signature can't be edited or spoofed.
const EMAIL_ADDRESS_RE = /^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[a-z]{2,}$/i;
const MAX_RECIPIENTS = 20;
const MAX_EMAIL_TEXT = 20000;
const MAX_SUBJECT = 255;

function escapeHtml(v) {
  return String(v).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Accepts an array or a comma/semicolon separated string.
function parseRecipients(v) {
  if (v == null || v === '') return [];
  const list = Array.isArray(v) ? v : String(v).split(/[,;]/);
  return list.map(a => String(a).trim()).filter(Boolean);
}

function emailSignature(req) {
  return `${req.user.username || 'E-Tech'} · E-Tech Systems Support`;
}

function composeEmailHtml(text, req) {
  const typed = escapeHtml(text).replace(/\r\n|\r|\n/g, '<br>');
  return `<div>${typed}</div><br><div>— ${escapeHtml(emailSignature(req))}</div>`;
}

// Returns an error message for bad input, or null.
function validateCompose({ to, cc, text, subject, toRequired, textRequired }) {
  if (toRequired && to.length === 0) return 'Add at least one recipient in To.';
  if (to.length + cc.length > MAX_RECIPIENTS) return `Too many recipients — the limit is ${MAX_RECIPIENTS}.`;
  const bad = [...to, ...cc].filter(a => !EMAIL_ADDRESS_RE.test(a));
  if (bad.length) return `Not a valid email address: ${bad.join(', ')}`;
  if (typeof text !== 'string') return 'The message text is missing.';
  if (textRequired && !text.trim()) return 'Write a message before sending.';
  if (text.length > MAX_EMAIL_TEXT) return `The message is too long — the limit is ${MAX_EMAIL_TEXT.toLocaleString('en-US')} characters.`;
  if (subject != null && (typeof subject !== 'string' || subject.length > MAX_SUBJECT)) return `The subject is too long — the limit is ${MAX_SUBJECT} characters.`;
  return null;
}

const toGraphRecipients = list => list.map(address => ({ emailAddress: { address } }));

app.post('/api/outlook/send', authMiddleware, requireStaff, async (req, res) => {
  const to = parseRecipients(req.body.to), cc = parseRecipients(req.body.cc);
  const subject = typeof req.body.subject === 'string' ? req.body.subject.trim() : '';
  const text = req.body.body;
  const invalid = validateCompose({ to, cc, text, subject, toRequired: true, textRequired: true });
  if (invalid) return res.status(400).json({ error: invalid });
  const graphToken = await getGraphToken(req);
  if (!graphToken) {
    console.error('Outlook send: no Graph token available for the shared mailbox');
    return res.status(503).json({ error: MAILBOX_DISCONNECTED });
  }
  const html = composeEmailHtml(text, req);
  const emailData = { message: { subject, body: { contentType: 'HTML', content: html }, toRecipients: toGraphRecipients(to) } };
  if (cc.length) emailData.message.ccRecipients = toGraphRecipients(cc);
  try {
    await axios.post(`https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/sendMail`, emailData, {
      headers: { Authorization: `Bearer ${graphToken}`, 'Content-Type': 'application/json' },
      timeout: 20000
    });
  } catch (err) {
    // Not saved locally: a copy in `emails` would look sent when it wasn't.
    return sendMailboxError(res, err, 'Outlook send error');
  }
  try {
    await pool.query('INSERT INTO emails (client_id,sender,recipient,subject,body,folder) VALUES ($1,$2,$3,$4,$5,$6)', [req.user.client_id||1,req.user.username,to.join(', '),subject,html,'sent']);
  } catch (dbErr) { console.error('Failed to save sent email locally:', dbErr.message); }
  await logActivity(1, req.user.username, 'Email', `Sent email to ${[...to, ...cc].join(', ')} — "${subject || '(no subject)'}"`);
  res.json({ success: true });
});

// Reply / reply all. Microsoft threads it, sets "RE:" and quotes the original.
// The original is read first for the activity log (recipient and subject).
app.post('/api/outlook/reply/:id', authMiddleware, requireStaff, async (req, res) => {
  const replyAll = req.body.replyAll === true;
  const cc = parseRecipients(req.body.cc);
  const subject = typeof req.body.subject === 'string' && req.body.subject.trim() ? req.body.subject.trim() : null;
  const text = req.body.comment;
  const invalid = validateCompose({ to: [], cc, text, subject, toRequired: false, textRequired: true });
  if (invalid) return res.status(400).json({ error: invalid });
  const graphToken = await getGraphToken(req);
  if (!graphToken) {
    console.error('Outlook reply: no Graph token available for the shared mailbox');
    return res.status(503).json({ error: MAILBOX_DISCONNECTED });
  }
  const messageUrl = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/messages/${encodeURIComponent(req.params.id)}`;
  const headers = { Authorization: `Bearer ${graphToken}`, 'Content-Type': 'application/json' };
  try {
    const { data: original } = await axios.get(messageUrl, { headers, timeout: 20000, params: { $select: 'subject,from,toRecipients,ccRecipients' } });
    const payload = { comment: composeEmailHtml(text, req) };
    if (subject || cc.length) {
      payload.message = {};
      if (subject) payload.message.subject = subject;
      if (cc.length) payload.message.ccRecipients = toGraphRecipients(cc);
    }
    await axios.post(`${messageUrl}/${replyAll ? 'replyAll' : 'reply'}`, payload, { headers, timeout: 20000 });
    const addr = r => r?.emailAddress?.address;
    let recipients = [addr(original.from)];
    if (replyAll) recipients = recipients.concat((original.toRecipients || []).map(addr), (original.ccRecipients || []).map(addr));
    recipients = [...new Set(recipients.concat(cc).filter(a => a && a.toLowerCase() !== SHARED_MAILBOX))];
    await logActivity(1, req.user.username, 'Email', `${replyAll ? 'Replied all' : 'Replied'} to ${recipients.join(', ') || 'unknown'} — "${subject || original.subject || '(no subject)'}"`);
    res.json({ success: true });
  } catch (err) {
    sendMailboxError(res, err, 'Outlook reply error');
  }
});

app.post('/api/outlook/forward/:id', authMiddleware, requireStaff, async (req, res) => {
  const to = parseRecipients(req.body.to), cc = parseRecipients(req.body.cc);
  const subject = typeof req.body.subject === 'string' && req.body.subject.trim() ? req.body.subject.trim() : null;
  const text = req.body.comment == null ? '' : req.body.comment;
  const invalid = validateCompose({ to, cc, text, subject, toRequired: true, textRequired: false });
  if (invalid) return res.status(400).json({ error: invalid });
  const graphToken = await getGraphToken(req);
  if (!graphToken) {
    console.error('Outlook forward: no Graph token available for the shared mailbox');
    return res.status(503).json({ error: MAILBOX_DISCONNECTED });
  }
  const messageUrl = `https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/messages/${encodeURIComponent(req.params.id)}`;
  const headers = { Authorization: `Bearer ${graphToken}`, 'Content-Type': 'application/json' };
  try {
    const { data: original } = await axios.get(messageUrl, { headers, timeout: 20000, params: { $select: 'subject' } });
    const payload = { comment: composeEmailHtml(text, req), toRecipients: toGraphRecipients(to) };
    if (subject || cc.length) {
      payload.message = {};
      if (subject) payload.message.subject = subject;
      if (cc.length) payload.message.ccRecipients = toGraphRecipients(cc);
    }
    await axios.post(`${messageUrl}/forward`, payload, { headers, timeout: 20000 });
    await logActivity(1, req.user.username, 'Email', `Forwarded "${subject || original.subject || '(no subject)'}" to ${[...to, ...cc].join(', ')}`);
    res.json({ success: true });
  } catch (err) {
    sendMailboxError(res, err, 'Outlook forward error');
  }
});

app.post('/api/outlook/read/:id', authMiddleware, requireStaff, async (req, res) => {
  const graphToken = await getGraphToken(req);
  if (!graphToken) return res.status(503).json({ error: 'No Microsoft Graph token available' });
  try { await axios.patch(`https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/messages/${req.params.id}`, { isRead: true }, { headers: { Authorization: `Bearer ${graphToken}`, 'Content-Type': 'application/json' }, timeout: 8000 }); res.json({ success: true }); }
  catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/outlook/flag/:id', authMiddleware, requireStaff, async (req, res) => {
  const { flagged } = req.body;
  const graphToken = await getGraphToken(req);
  if (!graphToken) return res.status(503).json({ error: 'No Microsoft Graph token available' });
  try { await axios.patch(`https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/messages/${req.params.id}`, { flag: flagged ? { flagStatus: 'flagged' } : { flagStatus: 'notFlagged' } }, { headers: { Authorization: `Bearer ${graphToken}`, 'Content-Type': 'application/json' }, timeout: 8000 }); res.json({ success: true }); }
  catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/outlook/delete/:id', authMiddleware, requireStaff, async (req, res) => {
  const graphToken = await getGraphToken(req);
  if (!graphToken) return res.status(503).json({ error: 'No Microsoft Graph token available' });
  try { await axios.post(`https://graph.microsoft.com/v1.0/users/${SHARED_MAILBOX}/messages/${req.params.id}/move`, { destinationId: 'deleteditems' }, { headers: { Authorization: `Bearer ${graphToken}`, 'Content-Type': 'application/json' }, timeout: 8000 }); res.json({ success: true }); }
  catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// FILES — MICROSOFT GRAPH ONEDRIVE
// ============================================================
// These read each person's own drive, so they stay on req.user.msToken.
// That token has the same one-hour expiry the inbox used to hit: after an
// hour these fail until the person signs in with Microsoft again.

app.get('/api/files/graph', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  try {
    const folder = req.query.folder || '';
    const endpoint = folder ? `https://graph.microsoft.com/v1.0/me/drive/root:/${folder}:/children` : 'https://graph.microsoft.com/v1.0/me/drive/root/children';
    const response = await axios.get(endpoint, { headers: { Authorization: `Bearer ${req.user.msToken}` } });
    const files = response.data.value.map(item => ({ id: item.id, name: item.name, type: item.folder ? 'folder' : (item.file?.mimeType||'file'), size: item.size, modified: item.lastModifiedDateTime, webUrl: item.webUrl, downloadUrl: item['@microsoft.graph.downloadUrl'], isFolder: !!item.folder }));
    res.json(files);
  } catch (err) { console.error('Files fetch error:', err.message); res.json([]); }
});

app.get('/api/files/download/:id', authMiddleware, async (req, res) => {
  try { const response = await axios.get(`https://graph.microsoft.com/v1.0/me/drive/items/${req.params.id}`, { headers: { Authorization: `Bearer ${req.user.msToken}` } }); res.redirect(response.data['@microsoft.graph.downloadUrl']); }
  catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// DATABASE EMAILS (local fallback)
// ============================================================

app.get('/api/emails', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const folder = req.query.folder || 'inbox';
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM emails WHERE client_id=$1 AND folder=$2 ORDER BY created_at DESC' : 'SELECT * FROM emails WHERE folder=$1 ORDER BY created_at DESC';
    const params = clientId ? [clientId,folder] : [folder];
    const result = await pool.query(query, params);
    res.json(result.rows);
  } catch (err) { res.json([]); }
});

app.post('/api/emails', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { sender, recipient, subject, body, folder } = req.body;
  const clientId = req.user.role === 'admin' ? 1 : req.user.client_id;
  try {
    const result = await pool.query('INSERT INTO emails (client_id,sender,recipient,subject,body,folder) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *', [clientId,sender,recipient,subject,body,folder||'inbox']);
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// STATIONS & MONITORS
// ============================================================

app.get('/api/stations', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM stations WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM stations ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/stations/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, name, zone, make, model, apps, ip_address, install_date, warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM stations WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    // Invited client accounts change status only (blockAssetEdit already
    // checked ownership and zone). The full update below would also null
    // out the date fields, which the client form never sends.
    if (isClientAccount(req)) {
      await pool.query('UPDATE stations SET status=COALESCE($1,status),updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND client_id=$3', [status, id, req.user.client_id]);
      await logActivity(assetClientId || req.user.client_id, req.user.username, 'Updated', `Station ${assetName} status updated (${assetClient})`);
      return res.json({ success: true });
    }
    const query = userClientId ? 
      'UPDATE stations SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),make=COALESCE($4,make),model=COALESCE($5,model),apps=COALESCE($6,apps),ip_address=COALESCE($7,ip_address),install_date=$8,warranty_expiry=$9,updated_at=CURRENT_TIMESTAMP WHERE id=$10 AND client_id=$11' :
      'UPDATE stations SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),make=COALESCE($4,make),model=COALESCE($5,model),apps=COALESCE($6,apps),ip_address=COALESCE($7,ip_address),install_date=$8,warranty_expiry=$9,updated_at=CURRENT_TIMESTAMP WHERE id=$10';
    const params = userClientId ? [name,zone,status,make,model,apps,ip_address,install_date,warranty_expiry,id,userClientId] : [name,zone,status,make,model,apps,ip_address,install_date,warranty_expiry,id];
    await pool.query(query, params);
    await saveNextServiceDue(req, 'stations', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Station ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/monitors', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM monitors WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM monitors ORDER BY zone,name';
    const params = clientId ? [clientId] : [];
    const result = await pool.query(query, params);
    res.json(withServiceDue(filterByZoneAccess(result.rows, req)));
  } catch (err) { res.json([]); }
});

app.put('/api/monitors/:id', authMiddleware, blockAssetEdit, readNextServiceDue, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { status, name, zone, make, model, size, install_date, warranty_expiry } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = await pool.query('SELECT name, client_id FROM monitors WHERE id=$1', [id]);
    const assetName = asset.rows[0]?.name || id;
    const assetClientId = asset.rows[0]?.client_id;
    const assetClient = await getClientNameById(assetClientId);
    // Invited client accounts change status only (blockAssetEdit already
    // checked ownership and zone). The full update below would also null
    // out the date fields, which the client form never sends.
    if (isClientAccount(req)) {
      await pool.query('UPDATE monitors SET status=COALESCE($1,status),updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND client_id=$3', [status, id, req.user.client_id]);
      await logActivity(assetClientId || req.user.client_id, req.user.username, 'Updated', `Monitor ${assetName} status updated (${assetClient})`);
      return res.json({ success: true });
    }
    const query = userClientId ?
      'UPDATE monitors SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),make=COALESCE($4,make),model=COALESCE($5,model),size=COALESCE($6,size),install_date=$7,warranty_expiry=$8,updated_at=CURRENT_TIMESTAMP WHERE id=$9 AND client_id=$10' :
      'UPDATE monitors SET name=COALESCE($1,name),zone=COALESCE($2,zone),status=COALESCE($3,status),make=COALESCE($4,make),model=COALESCE($5,model),size=COALESCE($6,size),install_date=$7,warranty_expiry=$8,updated_at=CURRENT_TIMESTAMP WHERE id=$9';
    const params = userClientId ? [name,zone,status,make,model,size,install_date,warranty_expiry,id,userClientId] : [name,zone,status,make,model,size,install_date,warranty_expiry,id];
    await pool.query(query, params);
    await saveNextServiceDue(req, 'monitors', id, userClientId);
    await logActivity(assetClientId || userClientId || 1, req.user.username, 'Updated', `Monitor ${assetName} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// R1: Other equipment, seen by the same roles as every other asset tab.
app.get('/api/other_equipment', authMiddleware, async (req, res) => {
  if (!dbConnected) return res.json([]);
  try {
    const clientId = req.user.role === 'admin' ? null : req.user.client_id;
    const query = clientId ? 'SELECT * FROM other_equipment WHERE client_id=$1 ORDER BY zone,name' : 'SELECT * FROM other_equipment ORDER BY zone,name';
    const result = await pool.query(query, clientId ? [clientId] : []);
    res.json(filterByZoneAccess(result.rows, req).map(r => ({ ...r, warranty_expiry: exportDate(r.warranty_expiry) || null })));
  } catch (err) { res.json([]); }
});

app.put('/api/other_equipment/:id', authMiddleware, blockAssetEdit, async (req, res) => {
  if (!dbConnected) return res.status(503).json({ error: 'DB not connected' });
  const { id } = req.params;
  const { name, zone, type, make, model, serial, ip_address, mac_address, warranty_expiry, comments } = req.body;
  try {
    const userClientId = req.user.role === 'admin' ? null : req.user.client_id;
    const asset = (await pool.query('SELECT name, client_id FROM other_equipment WHERE id=$1', [id])).rows[0];
    if (!asset) return res.status(404).json({ error: 'Not found' });
    const assetClient = await getClientNameById(asset.client_id);
    // Client accounts change comments only (blockAssetEdit already checked
    // ownership and zone).
    if (isClientAccount(req)) {
      await pool.query('UPDATE other_equipment SET comments=COALESCE($1,comments),updated_at=CURRENT_TIMESTAMP WHERE id=$2 AND client_id=$3', [comments, id, req.user.client_id]);
      await logActivity(asset.client_id || req.user.client_id, req.user.username, 'Updated', `Equipment ${asset.name || id} comments updated (${assetClient})`);
      return res.json({ success: true });
    }
    const params = [name, zone, type, make, model, serial, ip_address, mac_address === undefined ? undefined : formatMac(mac_address || ''), warranty_expiry ? parseExpiryDate(warranty_expiry) : null, comments, id];
    if (userClientId) params.push(userClientId);
    await pool.query(
      `UPDATE other_equipment SET name=COALESCE($1,name),zone=COALESCE($2,zone),type=COALESCE($3,type),make=COALESCE($4,make),model=COALESCE($5,model),serial=COALESCE($6,serial),
        ip_address=COALESCE($7,ip_address),mac_address=COALESCE($8,mac_address),warranty_expiry=$9,comments=COALESCE($10,comments),updated_at=CURRENT_TIMESTAMP
       WHERE id=$11${userClientId ? ' AND client_id=$12' : ''}`, params);
    await logActivity(asset.client_id || userClientId || 1, req.user.username, 'Updated', `Equipment ${asset.name || id} updated (${assetClient})`);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// MONTHLY REPORTS
// ============================================================

// ============================================================
// MONTHLY REPORTS
// ============================================================
// Every report is built once, saved in `reports` (so it can be viewed,
// printed or re-sent later), then emailed one recipient at a time with a
// `report_deliveries` row per recipient. The scheduled set (1st of the month,
// 5:00 PM Jamaica, covering the previous month) is claimed through a partial
// unique index before anything is sent, so each client gets at most one
// scheduled report per month across restarts and multiple app instances.

const REPORT_TZ = 'America/Jamaica';
const REPORT_HOUR = 17;
const JAMAICA_UTC_OFFSET_HOURS = 5; // Jamaica has no daylight saving: always UTC-5
const MAX_REPORT_ATTEMPTS = 3;
const MAX_REPORT_RECIPIENTS = 20;

// Same statements as migrations/006_reports.sql.
const REPORT_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS reports (
    id SERIAL PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('admin', 'client')),
    client_id INTEGER,
    period_start DATE NOT NULL,
    period_end DATE NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    html TEXT NOT NULL DEFAULT '',
    summary JSONB NOT NULL DEFAULT '{}',
    source TEXT NOT NULL CHECK (source IN ('scheduled', 'manual')),
    created_by TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS reports_one_scheduled_per_month ON reports (kind, COALESCE(client_id, 0), period_start) WHERE source = 'scheduled'`,
  `CREATE INDEX IF NOT EXISTS reports_created_at_idx ON reports (created_at DESC)`,
  `CREATE INDEX IF NOT EXISTS reports_client_idx ON reports (client_id, period_start DESC)`,
  `CREATE TABLE IF NOT EXISTS report_deliveries (
    id SERIAL PRIMARY KEY,
    report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    recipient TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('sent', 'failed')),
    error TEXT,
    attempts INTEGER NOT NULL DEFAULT 1,
    sent_by TEXT,
    last_attempt_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS report_deliveries_report_recipient ON report_deliveries (report_id, recipient)`,
  `CREATE INDEX IF NOT EXISTS report_deliveries_status_idx ON report_deliveries (status, created_at)`,
  `CREATE TABLE IF NOT EXISTS client_report_settings (
    client_id INTEGER PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    include_users BOOLEAN NOT NULL DEFAULT TRUE,
    excluded_user_ids INTEGER[] NOT NULL DEFAULT '{}',
    extra_recipients TEXT[] NOT NULL DEFAULT '{}',
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE TABLE IF NOT EXISTS report_admin_settings (
    id INTEGER PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    extra_recipients TEXT[] NOT NULL DEFAULT '{}',
    installed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  // installed_at marks when stored reports began. Catch-up only sends months
  // that fell due after it, so the first deploy doesn't re-send a month the
  // old code already emailed.
  `INSERT INTO report_admin_settings (id) VALUES (1) ON CONFLICT (id) DO NOTHING`,
];

async function runSchema(statements) {
  for (const sql of statements) await pool.query(sql);
}

function ensureReportTables() {
  return runSchema(REPORT_SCHEMA);
}

// Same statements as migrations/007_password_reset_expiry_alerts.sql.
const PASSWORD_RESET_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS password_resets (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMP NOT NULL,
    used_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS password_resets_user_idx ON password_resets (user_id)`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at TIMESTAMP`,
  // FEAT-008: names for client users (and the name an invite was sent with).
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS first_name TEXT`,
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS last_name TEXT`,
  `ALTER TABLE invites ADD COLUMN IF NOT EXISTS first_name TEXT`,
  `ALTER TABLE invites ADD COLUMN IF NOT EXISTS last_name TEXT`,
  // FEAT-010: a client user's email choices; NULL = the defaults for their role.
  `ALTER TABLE users ADD COLUMN IF NOT EXISTS email_prefs JSONB`,
  // FEAT-009: replies to SR emails filed into the SR's chat.
  `CREATE TABLE IF NOT EXISTS sr_email_threads (
    id SERIAL PRIMARY KEY,
    sr_id INTEGER NOT NULL,
    conversation_id TEXT,
    internet_message_id TEXT,
    sent_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS sr_email_threads_conv_idx ON sr_email_threads (conversation_id)`,
  `CREATE INDEX IF NOT EXISTS sr_email_threads_msg_idx ON sr_email_threads (internet_message_id)`,
  `CREATE TABLE IF NOT EXISTS sr_email_inbound (
    internet_message_id TEXT PRIMARY KEY,
    graph_id TEXT,
    sr_id INTEGER,
    outcome TEXT NOT NULL,
    detail TEXT,
    processed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `ALTER TABLE sr_messages ADD COLUMN IF NOT EXISTS via_email BOOLEAN NOT NULL DEFAULT FALSE`,
];

const EXPIRY_ALERT_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS expiry_alerts_sent (
    id SERIAL PRIMARY KEY,
    asset_table TEXT NOT NULL,
    asset_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('warranty', 'licence', 'warranty-controller', 'warranty-reader', 'warranty-lock')),
    expiry_date DATE NOT NULL,
    threshold INTEGER NOT NULL CHECK (threshold IN (60, 30)),
    report_id INTEGER,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (asset_table, asset_id, kind, expiry_date, threshold)
  )`,
  `ALTER TABLE client_report_settings ADD COLUMN IF NOT EXISTS expiry_alerts BOOLEAN NOT NULL DEFAULT TRUE`,
  `ALTER TABLE report_admin_settings ADD COLUMN IF NOT EXISTS expiry_last_run DATE`,
  // reports.kind gains 'expiry' (the daily warranty and licence digests).
  `DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'reports_kind_check' AND pg_get_constraintdef(oid) LIKE '%expiry%') THEN
      ALTER TABLE reports DROP CONSTRAINT IF EXISTS reports_kind_check;
      ALTER TABLE reports ADD CONSTRAINT reports_kind_check CHECK (kind IN ('admin', 'client', 'expiry'));
    END IF;
  END $$`,
  // Door parts are alerted separately (also in migrations/008): a kind CHECK
  // from before the split is replaced with one that allows the part kinds.
  `DO $$
  DECLARE c RECORD; dropped BOOLEAN := FALSE;
  BEGIN
    FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'expiry_alerts_sent'::regclass AND contype = 'c'
        AND pg_get_constraintdef(oid) LIKE '%kind%' AND pg_get_constraintdef(oid) NOT LIKE '%warranty-lock%' LOOP
      EXECUTE format('ALTER TABLE expiry_alerts_sent DROP CONSTRAINT %I', c.conname);
      dropped := TRUE;
    END LOOP;
    IF dropped THEN
      ALTER TABLE expiry_alerts_sent ADD CONSTRAINT expiry_alerts_sent_kind_check
        CHECK (kind IN ('warranty', 'licence', 'warranty-controller', 'warranty-reader', 'warranty-lock'));
    END IF;
  END $$`,
];

// Same statements as migrations/008_door_component_warranties.sql. The copy of
// the old single warranty_expiry into the three part columns runs only in the
// run that creates them, so a part cleared later is never refilled; a value
// that isn't a readable YYYY-MM-DD date is left for staff to enter by hand.
const DOOR_WARRANTY_SCHEMA = [
  `DO $$
  DECLARE r RECORD;
  BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'doors' AND column_name = 'controller_warranty_expiry') THEN
      ALTER TABLE doors ADD COLUMN controller_warranty_expiry DATE;
      ALTER TABLE doors ADD COLUMN IF NOT EXISTS reader_warranty_expiry DATE;
      ALTER TABLE doors ADD COLUMN IF NOT EXISTS lock_warranty_expiry DATE;
      FOR r IN SELECT id, substring(warranty_expiry::text from '^[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}') AS w FROM doors
          WHERE warranty_expiry IS NOT NULL AND controller_warranty_expiry IS NULL AND reader_warranty_expiry IS NULL AND lock_warranty_expiry IS NULL LOOP
        CONTINUE WHEN r.w IS NULL;
        BEGIN
          UPDATE doors SET controller_warranty_expiry = r.w::date, reader_warranty_expiry = r.w::date, lock_warranty_expiry = r.w::date WHERE id = r.id;
        EXCEPTION WHEN others THEN NULL;
        END;
      END LOOP;
    END IF;
  END $$`,
  `ALTER TABLE doors ADD COLUMN IF NOT EXISTS reader_warranty_expiry DATE`,
  `ALTER TABLE doors ADD COLUMN IF NOT EXISTS lock_warranty_expiry DATE`,
];

// Same statements as migrations/009_next_service_due.sql. Every physical asset
// table (not software) gets next_service_due, defaulting to today + 3 months.
// The backfill of existing rows runs only in the run that creates the column
// and only fills NULLs, so a restart never resets a date (or a date staff
// cleared on purpose).
const SERVICE_DUE_TABLES = ['cameras', 'doors', 'servers', 'storage', 'switches', 'intrusion', 'stations', 'monitors'];
const SERVICE_DUE_SCHEMA = SERVICE_DUE_TABLES.map(t => `DO $$
  BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = '${t}' AND column_name = 'next_service_due') THEN
      ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS next_service_due DATE DEFAULT (CURRENT_DATE + INTERVAL '3 months')::date;
      UPDATE ${t} SET next_service_due = (CURRENT_DATE + INTERVAL '3 months')::date WHERE next_service_due IS NULL;
    END IF;
  END $$`);

// Same statements as migrations/014_eest_link.sql. The EEST client and site
// each CAMS client and zone is linked to, and the queue of calls to EEST.
const EEST_LINK_SCHEMA = [
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS eest_client_id TEXT`,
  // INT-9 (migrations/026_client_full_name.sql): the full name sent by Operations Center, for staff.
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS full_name TEXT`,
  `CREATE UNIQUE INDEX IF NOT EXISTS clients_eest_client_id_key ON clients (eest_client_id) WHERE eest_client_id IS NOT NULL`,
  `ALTER TABLE zones ADD COLUMN IF NOT EXISTS eest_site_id TEXT`,
  `CREATE UNIQUE INDEX IF NOT EXISTS zones_eest_site_id_key ON zones (eest_site_id) WHERE eest_site_id IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS eest_outbox (
    id SERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    last_error_at TIMESTAMP,
    next_try_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    sent_at TIMESTAMP
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS eest_outbox_pending_key ON eest_outbox (kind, ref) WHERE status = 'pending'`,
];

// Same statements as migrations/015_eest_devices.sql. Every asset table gets
// eest_device_id (the EEST install device it came from, unique), and
// eest_asset_sources keeps where each came from and what EEST sent last.
// Maintenance SLA, set in EEST (EEST-015) and shown read-only here. Same
// statements as migrations/016_client_sla.sql.
const CLIENT_SLA_SCHEMA = [
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS maintenance_sla BOOLEAN NOT NULL DEFAULT false`,
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS sla_start DATE`,
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS sla_end DATE`,
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS sla_interval_months INTEGER NOT NULL DEFAULT 3`,
  // FEAT-011: one "Time to schedule your next service" email per client per due date (also in migrations/027).
  `CREATE TABLE IF NOT EXISTS service_nudges_sent (client_id INTEGER NOT NULL, due_date DATE NOT NULL, recipients TEXT, sent_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (client_id, due_date))`,
];

// Same statements as migrations/018_client_attention.sql. One row per answer a
// client gave on their dashboard's "Needs your attention" (FEAT-006): kind
// visit (item_key "<EEST task id>|<visit date>"), access ("<EEST project
// id>|<start date>"), quote (the expiry group; detail.items lists the items)
// or maintenance (the zone; detail.sr is the service request it created).
const CLIENT_ATTENTION_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS client_attention_actions (
    id SERIAL PRIMARY KEY,
    client_id INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('visit', 'access', 'quote', 'maintenance')),
    item_key TEXT NOT NULL,
    detail JSONB NOT NULL DEFAULT '{}',
    user_email TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_client_attention_actions ON client_attention_actions (client_id, kind, item_key)`,
];
// Demo data (FEAT-007): demo service requests, and whether the client's
// portal shows them (and its EEST demo projects).
const DEMO_SCHEMA = [
  `ALTER TABLE service_requests ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT false`,
  `ALTER TABLE clients ADD COLUMN IF NOT EXISTS portal_demo BOOLEAN NOT NULL DEFAULT false`,
];
// Door parts from EEST: a door's reader, lock, controller and other hardware
// each fill in the door's record. eest_door_id is EEST's door; eest_door_parts
// says which EEST devices fill which doors (a controller can serve several).
const EEST_DOOR_PARTS_SCHEMA = [
  `ALTER TABLE doors ADD COLUMN IF NOT EXISTS eest_door_id TEXT`,
  `CREATE UNIQUE INDEX IF NOT EXISTS doors_eest_door_id_key ON doors (eest_door_id) WHERE eest_door_id IS NOT NULL`,
  `ALTER TABLE doors ADD COLUMN IF NOT EXISTS mac_address TEXT`,
  `CREATE TABLE IF NOT EXISTS eest_door_parts (
    eest_device_id TEXT NOT NULL,
    door_id INTEGER NOT NULL REFERENCES doors(id) ON DELETE CASCADE,
    part TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (eest_device_id, door_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_eest_door_parts_door ON eest_door_parts (door_id)`,
];

// Same statements as migrations/017_sr_messages.sql. Messages are never
// edited or deleted. sr_message_reads.user_id is the reader: 'u<id>' for
// client accounts, 'staff:<username>' for E-Tech staff (whose env and
// Microsoft logins have no users row).
const SR_MESSAGE_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS sr_messages (
    id SERIAL PRIMARY KEY,
    sr_id INTEGER NOT NULL REFERENCES service_requests(id) ON DELETE CASCADE,
    author_user_id TEXT,
    author_name TEXT NOT NULL,
    author_side TEXT NOT NULL CHECK (author_side IN ('etech', 'client')),
    body TEXT NOT NULL,
    asks_client BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sr_messages_sr ON sr_messages (sr_id, id)`,
  `CREATE TABLE IF NOT EXISTS sr_message_reads (
    sr_id INTEGER NOT NULL REFERENCES service_requests(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL,
    last_read_id INTEGER NOT NULL DEFAULT 0,
    last_read_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (sr_id, user_id)
  )`,
];

// INT-7: dark-theme logo files, how each logo shows per theme, and when the logos last changed
// (for the sync with EEST). Same statements as migrations/025_client_logo_display.sql. The
// one-time move runs only when logo_display is first added, so existing clients look as before:
// light = original; the full logo on dark = original when "keep colours" was ticked, otherwise
// recoloured white (as the forced-white filter showed it; the repo has no -dark logo files);
// icons on dark = original (they were never filtered).
const CLIENT_LOGO_SCHEMA = [
  'ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_dark_url TEXT',
  'ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_full_dark_url TEXT',
  'ALTER TABLE clients ADD COLUMN IF NOT EXISTS logos_updated_at TIMESTAMPTZ',
  'ALTER TABLE clients ADD COLUMN IF NOT EXISTS logos_sent_eest BOOLEAN NOT NULL DEFAULT false',
  `DO $$
  BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'clients' AND column_name = 'logo_display') THEN
      ALTER TABLE clients ADD COLUMN logo_display JSONB;
      UPDATE clients SET logo_display = jsonb_build_object(
        'full', jsonb_build_object('light', jsonb_build_object('mode', 'original'),
          'dark', CASE WHEN COALESCE(logo_keep_colours, false) THEN jsonb_build_object('mode', 'original') ELSE jsonb_build_object('mode', 'recolour', 'color', '#ffffff') END),
        'icon', jsonb_build_object('light', jsonb_build_object('mode', 'original'), 'dark', jsonb_build_object('mode', 'original')));
    END IF;
  END $$`,
];

// R1: the Other equipment asset tab. Same statements as migrations/024_other_equipment.sql.
const OTHER_EQUIPMENT_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS other_equipment (
    id SERIAL PRIMARY KEY,
    client_id INTEGER,
    name TEXT,
    zone TEXT,
    type TEXT,
    make TEXT,
    model TEXT,
    serial TEXT,
    ip_address TEXT,
    mac_address TEXT,
    warranty_expiry DATE,
    comments TEXT,
    eest_device_id TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  )`,
  `CREATE UNIQUE INDEX IF NOT EXISTS other_equipment_eest_device_id_key ON other_equipment (eest_device_id) WHERE eest_device_id IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS other_equipment_client_idx ON other_equipment (client_id)`,
];

const EEST_DEVICE_SCHEMA = [
  ...['cameras', 'doors', 'servers', 'switches', 'software', 'storage', 'intrusion', 'stations', 'monitors'].flatMap(t => [
    `ALTER TABLE ${t} ADD COLUMN IF NOT EXISTS eest_device_id TEXT`,
    `CREATE UNIQUE INDEX IF NOT EXISTS ${t}_eest_device_id_key ON ${t} (eest_device_id) WHERE eest_device_id IS NOT NULL`,
  ]),
  `CREATE TABLE IF NOT EXISTS eest_asset_sources (
    asset_table TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    eest_device_id TEXT,
    installed_by TEXT,
    installed_on DATE,
    project_id TEXT,
    project_name TEXT,
    project_url TEXT,
    serial TEXT,
    firmware TEXT,
    last_sent JSONB,
    removed_in_eest_at TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (asset_table, asset_id)
  )`,
];

// Same statements as migrations/010_camera_login.sql. Camera login username
// and password, plain text, seen and changed by admins only.
// one_time_steps records startup steps that must never run twice.
const CAMERA_LOGIN_SCHEMA = [
  `ALTER TABLE cameras ADD COLUMN IF NOT EXISTS login_username TEXT DEFAULT ''`,
  `ALTER TABLE cameras ADD COLUMN IF NOT EXISTS login_password TEXT DEFAULT ''`,
  `CREATE TABLE IF NOT EXISTS one_time_steps (
    name TEXT PRIMARY KEY,
    ran_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`,
];

// Pulls a camera login out of a comment. The comment is split into parts on
// "; " or " · ". A part is a login part only if it is exactly a labelled
// value: "Username: root", "User: admin", "Password: abc", "Login: admin / abc"
// or "Username: root Password: abc". Values are single words (no spaces).
// Returns null when there is nothing to move, or when anything about a
// password is unclear (a part mentions a password but isn't one of the forms
// above, or two parts disagree), so that comment is left alone. Otherwise
// returns the username/password found ('' if none) and the comment with the
// login parts removed and everything else exactly as it was.
const LOGIN_USER_LABEL = '(?:user(?:[ _-]?name)?|login(?:[ _-]?(?:user(?:[ _-]?name)?|name))?)';
const LOGIN_PASS_LABEL = '(?:pass(?:word)?|pwd|pw)';
const LOGIN_PART_PATTERNS = [
  { re: new RegExp(`^${LOGIN_USER_LABEL}\\s*[:=]\\s*(\\S+)\\s*,?\\s*${LOGIN_PASS_LABEL}\\s*[:=]\\s*(\\S+)$`, 'i'), user: 1, pass: 2 },
  { re: new RegExp(`^(?:${LOGIN_USER_LABEL}|credentials|creds?)\\s*[:=]\\s*([^\\s/]+)\\s*/\\s*(\\S+)$`, 'i'), user: 1, pass: 2 },
  { re: new RegExp(`^${LOGIN_USER_LABEL}\\s*[:=]\\s*([^\\s/]+)$`, 'i'), user: 1 },
  { re: new RegExp(`^${LOGIN_PASS_LABEL}\\s*[:=]\\s*(\\S+)$`, 'i'), pass: 1 },
];
const MENTIONS_PASSWORD = /pass(?:word|wd)?\b|\bpwd\b|\bpw\b/i;

function extractCameraLogin(comment) {
  if (!comment || typeof comment !== 'string') return null;
  const tokens = comment.split(/(; | · )/); // even = parts, odd = separators
  let username = '', password = '', found = false;
  const removed = new Set();
  for (let i = 0; i < tokens.length; i += 2) {
    const part = tokens[i].trim();
    const match = LOGIN_PART_PATTERNS.map(p => ({ p, m: part.match(p.re) })).find(x => x.m);
    if (!match) {
      if (MENTIONS_PASSWORD.test(part)) return null;
      continue;
    }
    const u = match.p.user ? match.m[match.p.user] : '';
    const pw = match.p.pass ? match.m[match.p.pass] : '';
    if ((u && username && u !== username) || (pw && password && pw !== password)) return null;
    if (u) username = u;
    if (pw) password = pw;
    removed.add(i);
    found = true;
  }
  if (!found) return null;
  // Rebuild from the kept parts, each keeping the separator that came before it.
  let rest = '', first = true;
  for (let i = 0; i < tokens.length; i += 2) {
    if (removed.has(i)) continue;
    rest += (first ? '' : tokens[i - 1]) + tokens[i];
    first = false;
  }
  return { username, password, comment: rest };
}

// One-time: move logins written in camera comments into login_username /
// login_password. The one_time_steps row is written in the same transaction,
// so it runs exactly once even with several server instances. A login is only
// moved into an empty field (or one already holding the same value);
// otherwise that camera's comment is left alone.
async function moveCameraLoginsFromComments() {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const claim = await client.query("INSERT INTO one_time_steps (name) VALUES ('camera_logins_from_comments') ON CONFLICT (name) DO NOTHING RETURNING name");
    if (!claim.rowCount) { await client.query('ROLLBACK'); return; }
    const cams = await client.query("SELECT id, comments, login_username, login_password FROM cameras WHERE comments IS NOT NULL AND comments <> ''");
    let moved = 0;
    for (const cam of cams.rows) {
      const login = extractCameraLogin(cam.comments);
      if (!login) continue;
      const curUser = cam.login_username || '', curPass = cam.login_password || '';
      if ((login.username && curUser && curUser !== login.username) || (login.password && curPass && curPass !== login.password)) continue;
      await client.query('UPDATE cameras SET login_username=$1, login_password=$2, comments=$3 WHERE id=$4',
        [login.username || curUser, login.password || curPass, login.comment, cam.id]);
      moved++;
    }
    await client.query('COMMIT');
    console.log(`✅ Camera logins moved out of comments (${moved} camera${moved === 1 ? '' : 's'})`);
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

function jamaicaParts(date = new Date()) {
  const parts = {};
  new Intl.DateTimeFormat('en-US', { timeZone: REPORT_TZ, year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', hourCycle: 'h23' })
    .formatToParts(date).forEach(p => { parts[p.type] = Number(p.value); });
  return { year: parts.year, month: parts.month, day: parts.day, hour: parts.hour };
}

// 5:00 PM Jamaica on the 1st of the month after the given one (month is
// 1-based; Date.UTC rolls month 12 over into January).
function monthlyReportDueAt(year, month) {
  return new Date(Date.UTC(year, month, 1, REPORT_HOUR + JAMAICA_UTC_OFFSET_HOURS));
}

function nextMonthlyReportAt(now = new Date()) {
  const j = jamaicaParts(now);
  const thisMonth = monthlyReportDueAt(j.year, j.month - 1);
  return thisMonth > now ? thisMonth : monthlyReportDueAt(j.year, j.month);
}

// A calendar month (month is 1-based). With no arguments it is the previous
// month — e.g. a report sent on the 1st of February covers all of January.
// Date's month arithmetic handles the January/December year rollover.
function getMonthRange(year, month) {
  if (year == null || month == null) {
    const now = new Date();
    year = now.getFullYear();
    month = now.getMonth(); // 0-based current month = 1-based previous month
  }
  const start = new Date(year, month - 1, 1, 0, 0, 0, 0);
  const end = new Date(year, month, 0, 23, 59, 59, 999);
  const pad = n => String(n).padStart(2, '0');
  const y = start.getFullYear(), m = start.getMonth() + 1;
  return { start, end, year: y, month: m, period: `${y}-${pad(m)}`, periodStart: `${y}-${pad(m)}-01`, periodEnd: `${y}-${pad(m)}-${pad(end.getDate())}` };
}

// The month the scheduled reports cover right now: the one before the
// current Jamaica month.
function previousReportPeriod(now = new Date()) {
  const j = jamaicaParts(now);
  return getMonthRange(j.year, j.month - 1);
}

function formatDateRange(start, end) {
  const options = { day: 'numeric', month: 'long', year: 'numeric' };
  return `${start.toLocaleDateString('en-GB', options)} — ${end.toLocaleDateString('en-GB', options)}`;
}

// Lowercased, trimmed and de-duplicated, keeping the first occurrence's order.
function normaliseEmails(list) {
  return [...new Set((list || []).filter(e => typeof e === 'string' && e.trim()).map(e => e.trim().toLowerCase()))];
}

// Returns { emails } or { error } for a list of addresses typed by an admin.
function validateReportEmails(v) {
  if (v != null && !Array.isArray(v) && typeof v !== 'string') return { error: 'Recipients must be a list of email addresses.' };
  const emails = normaliseEmails(parseRecipients(v));
  const bad = emails.filter(a => !EMAIL_ADDRESS_RE.test(a));
  if (bad.length) return { error: `Not a valid email address: ${bad.join(', ')}` };
  if (emails.length > MAX_REPORT_RECIPIENTS) return { error: `Too many addresses — the limit is ${MAX_REPORT_RECIPIENTS}.` };
  return { emails };
}

// A client's monthly report recipients under its settings (no settings row =
// the defaults): nobody if reports are off; otherwise the contact email, the
// client's active users unless include_users is off (minus any excluded
// ones), plus any extra recipients.
// key (FEAT-010): which kind of email, so client users who switched it off
// are left out ('monthly_report' or 'renewals').
async function clientRecipients(clientId, key = 'monthly_report') {
  const result = await pool.query(
    `SELECT c.email, s.enabled, s.include_users, s.excluded_user_ids, s.extra_recipients
     FROM clients c LEFT JOIN client_report_settings s ON s.client_id = c.id WHERE c.id = $1`,
    [clientId]
  );
  const row = result.rows[0];
  if (!row || row.enabled === false) return [];
  let users = [];
  if (row.include_users !== false) {
    const u = await pool.query(
      "SELECT DISTINCT LOWER(email) AS email FROM users WHERE client_id=$1 AND status='active' AND id <> ALL($2::int[])",
      [clientId, row.excluded_user_ids || []]
    );
    users = u.rows.map(r => r.email);
  }
  return filterByEmailPref([row.email, ...users, ...(row.extra_recipients || [])], key);
}

// support@ always gets the admin report, plus any extra recipients.
async function adminReportExtras() {
  const result = await pool.query('SELECT extra_recipients FROM report_admin_settings WHERE id = 1');
  return result.rows[0]?.extra_recipients || [];
}

async function adminRecipients() {
  return normaliseEmails([ADMIN_EMAIL, ...(await adminReportExtras())]);
}

// EEST sections of the monthly client report (INT-6): projects, maintenance
// visits and service times, from EEST's client summary for a linked client.
// Never prices. If EEST can't be reached the report goes out without them and
// the report's delivery log says why (summary.eest).
function eestHours(h) {
  if (h == null || !isFinite(h)) return '—';
  return h < 48 ? `${(Math.round(h * 10) / 10)} hour${h === 1 ? '' : 's'}` : `${Math.round(h / 24 * 10) / 10} days`;
}
async function eestReportSections(clientId, range) {
  const c = (await pool.query('SELECT eest_client_id FROM clients WHERE id=$1', [clientId])).rows[0];
  if (!c || !c.eest_client_id) return { html: '', status: { included: false, note: 'Client is not linked to Operations Center, so no project or maintenance sections.' } };
  if (!eestBase() || !eestKey()) return { html: '', status: { included: false, note: 'Operations Center link is not set up, so no project or maintenance sections.' } };
  let s;
  try {
    s = await callEest('GET', `/client-summary?client=${encodeURIComponent(c.eest_client_id)}&month=${range.period}`);
  } catch (err) {
    await logActivity(clientId, 'CAMS', 'Updated', `Monthly report for ${range.period} built without Operations Center sections: ${err.message}`);
    return { html: '', status: { included: false, note: `Operations Center couldn't be reached (${String(err.message).slice(0, 200)}), so the report went without its project, maintenance and service sections.` } };
  }
  const fmtDay = v => v ? new Date(v).toLocaleDateString('en-GB', { timeZone: 'America/Jamaica', day: 'numeric', month: 'short', year: 'numeric' }) : '—';
  const table = (head, rows) => `<table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;margin-top:12px;"><tr style="background:#f0f0f0;">${head.map(h => `<th>${h}</th>`).join('')}</tr>${rows.join('')}</table>`;
  const p = s.projects || {}, m = s.maintenance || {}, sv = s.service || {};
  const active = p.active || [], completed = p.completed || [];
  let html = '<h3 style="color:#1a3a5c;">Projects</h3>';
  if (!active.length && !completed.length) html += '<p>No active projects this period.</p>';
  if (active.length) html += table(['Project', 'Stage', 'Devices installed', 'Waiting on you'], active.map(x =>
    `<tr><td>${escapeHtml(x.name)}${x.site ? `<br><span style="color:#666;">${escapeHtml(x.site)}</span>` : ''}</td><td>${escapeHtml(x.stage || '')}</td><td>${x.installedPct == null ? '—' : `${x.installedPct}% (${x.installed} of ${x.devices})`}</td><td>${(x.waitingOnClient || []).length ? x.waitingOnClient.map(w => `Change order to approve: ${escapeHtml(w.title)} (sent ${fmtDay(w.sentAt)})`).join('<br>') : '—'}</td></tr>`));
  if (completed.length) html += `<p style="margin-top:12px;"><strong>Completed this month:</strong> ${completed.map(x => `${escapeHtml(x.name)} (${fmtDay(x.completedAt)})`).join(', ')}</p>`;
  const done = m.done || [], booked = m.booked || [];
  if (done.length || booked.length || m.devicesServiced) {
    html += '<h3 style="color:#1a3a5c;">Maintenance</h3>';
    html += `<p><strong>${m.devicesServiced || 0}</strong> device${m.devicesServiced === 1 ? '' : 's'} serviced this month${done.length ? `, ${done.length} visit${done.length === 1 ? '' : 's'} completed` : ''}.</p>`;
    if (done.length) html += table(['Visit', 'Completed', 'Devices serviced'], done.map(v => `<tr><td>${escapeHtml(v.title)}</td><td>${fmtDay(v.completedAt)}</td><td>${Number(v.devicesServiced) || 0}</td></tr>`));
    if (booked.length) html += '<p style="margin-top:12px;"><strong>Booked for next month:</strong></p>' + table(['Visit', 'Due', 'Devices', 'Technician'], booked.map(v => `<tr><td>${escapeHtml(v.title)}</td><td>${fmtDay(v.dueDate)}</td><td>${Number(v.devices) || 0}</td><td>${escapeHtml(v.technician || 'To be assigned')}</td></tr>`));
  }
  // Service times from CAMS's own request times where it has them (EEST's receipt time otherwise).
  const reqs = sv.requests || [];
  if (reqs.length) {
    const ids = reqs.map(r => Number(r.camsRequestId)).filter(Number.isInteger);
    const created = Object.fromEntries((await pool.query('SELECT id, created_at FROM service_requests WHERE client_id=$1 AND id = ANY($2::int[]) AND NOT is_demo', [clientId, ids])).rows.map(r => [r.id, r.created_at]));
    const respond = [], resolve = [];
    for (const r of reqs) {
      const from = new Date(created[r.camsRequestId] || r.receivedAt);
      if (r.startedAt || r.completedAt) respond.push(Math.max(0, (new Date(r.startedAt || r.completedAt) - from) / 3600000));
      if (r.completedAt) resolve.push(Math.max(0, (new Date(r.completedAt) - from) / 3600000));
    }
    const avg = xs => xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null;
    const t = sv.targets;
    html += '<h3 style="color:#1a3a5c;">Service performance</h3>' + table(['', 'Average', ...(t ? ['Your SLA target'] : [])], [
      `<tr><td><strong>Time to respond</strong></td><td>${eestHours(avg(respond))}</td>${t ? `<td>${eestHours(t.respondHours)}</td>` : ''}</tr>`,
      `<tr><td><strong>Time to resolve</strong></td><td>${eestHours(avg(resolve))}</td>${t ? `<td>${eestHours(t.resolveHours)}</td>` : ''}</tr>`,
    ]) + `<p style="color:#666;font-size:12px;">Across ${reqs.length} service request${reqs.length === 1 ? '' : 's'} closed this month, from when each was raised.</p>`;
  }
  return { html, status: { included: true, note: 'Project, maintenance and service sections included from Operations Center.' } };
}

async function buildClientReport(clientId, range) {
  const { start, end } = range;
  const dateRangeStr = formatDateRange(start, end);

  const clientResult = await pool.query('SELECT name FROM clients WHERE id=$1', [clientId]);
  if (!clientResult.rows[0]) throw new Error(`Client ${clientId} not found`);
  const clientName = clientResult.rows[0].name;
  const clientNameHtml = escapeHtml(clientName);

  const cameras = await pool.query('SELECT status FROM cameras WHERE client_id=$1', [clientId]);
  const doors = await pool.query('SELECT status FROM doors WHERE client_id=$1', [clientId]);
  const servers = await pool.query('SELECT status FROM servers WHERE client_id=$1', [clientId]);
  const switches = await pool.query('SELECT status FROM switches WHERE client_id=$1', [clientId]);

  const totalAssets = cameras.rowCount + doors.rowCount + servers.rowCount + switches.rowCount;
  const onlineAssets = cameras.rows.filter(c => c.status === 'Online' || c.status === 'Working').length +
                       doors.rows.filter(d => d.status === 'Online' || d.status === 'Working').length +
                       servers.rows.filter(s => s.status === 'Online').length +
                       switches.rows.filter(s => s.status === 'Online').length;
  const offlineAssets = totalAssets - onlineAssets;
  const healthPct = totalAssets > 0 ? ((onlineAssets / totalAssets) * 100).toFixed(1) : '100.0';

  const srsPeriod = await pool.query(
    'SELECT * FROM service_requests WHERE client_id=$1 AND created_at >= $2 AND created_at <= $3 AND NOT is_demo ORDER BY created_at DESC',
    [clientId, start.toISOString(), end.toISOString()]
  );

  const srsCreated = srsPeriod.rows.length;
  const srsResolved = srsPeriod.rows.filter(sr => sr.status === 'Resolved').length;

  const openSRs = await pool.query(
    "SELECT * FROM service_requests WHERE client_id=$1 AND status != 'Resolved' AND NOT is_demo ORDER BY created_at DESC",
    [clientId]
  );

  const highPriorityOpen = openSRs.rows.filter(sr => sr.priority === 'High').length;

  let srTable = '';
  if (srsPeriod.rows.length > 0) {
    srTable = `<table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;margin-top:12px;">
      <tr style="background:#f0f0f0;"><th>SR ID</th><th>Subject</th><th>Priority</th><th>Status</th><th>Assigned</th><th>Created</th></tr>`;
    srsPeriod.rows.forEach(sr => {
      const createdDate = new Date(sr.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: '2-digit' });
      srTable += `<tr><td>${escapeHtml(sr.sr_id)}</td><td>${escapeHtml(sr.subject)}</td><td>${escapeHtml(sr.priority)}</td><td>${escapeHtml(sr.status)}</td><td>${escapeHtml(sr.assigned_to || 'Unassigned')}</td><td>${createdDate}</td></tr>`;
    });
    srTable += '</table>';
  } else {
    srTable = '<p>No service requests were created or updated during this period.</p>';
  }

  const eest = await eestReportSections(clientId, range);

  const html = `
    <div style="font-family:Arial,sans-serif;max-width:650px;margin:0 auto;">
      <h2 style="color:#1a3a5c;">CAMS Monthly Report</h2>
      <p><strong>Client:</strong> ${clientNameHtml}</p>
      <p><strong>Period:</strong> ${dateRangeStr}</p>
      <hr>
      <p>Dear ${clientNameHtml} Team,</p>
      <p>Here is your monthly asset management summary from E-Tech Systems.</p>
      <h3 style="color:#1a3a5c;">Overview</h3>
      <p>Over the past month, <strong>${srsCreated} service requests</strong> were raised for your sites and <strong>${srsResolved} were resolved</strong>. You currently have <strong>${openSRs.rows.length} open requests</strong>, <strong>${highPriorityOpen} of which ${highPriorityOpen === 1 ? 'is' : 'are'} high priority</strong>${highPriorityOpen > 0 ? ' and require immediate attention' : ''}.</p>
      <p>Your asset health stands at <strong>${healthPct}%</strong> with <strong>${onlineAssets} of ${totalAssets} assets</strong> online and healthy. <strong>${offlineAssets} assets</strong> are currently offline or defective and may need servicing.</p>
      <h3 style="color:#1a3a5c;">Key Figures</h3>
      <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;">
        <tr style="background:#f0f0f0;"><td><strong>Service Requests Created</strong></td><td>${srsCreated}</td></tr>
        <tr><td><strong>Service Requests Resolved</strong></td><td>${srsResolved}</td></tr>
        <tr style="background:#f0f0f0;"><td><strong>Currently Open SRs</strong></td><td>${openSRs.rows.length}</td></tr>
        <tr><td><strong>High Priority Open SRs</strong></td><td>${highPriorityOpen}</td></tr>
        <tr style="background:#f0f0f0;"><td><strong>Total Assets</strong></td><td>${totalAssets}</td></tr>
        <tr><td><strong>Online / Healthy</strong></td><td>${onlineAssets} (${healthPct}%)</td></tr>
        <tr style="background:#f0f0f0;"><td><strong>Offline / Defective</strong></td><td>${offlineAssets}</td></tr>
      </table>
      <h3 style="color:#1a3a5c;">Service Requests This Period</h3>
      ${srTable}
      ${highPriorityOpen > 0 ? `<h3 style="color:#cc0000;">Priority Items In Progress</h3><p><strong>${highPriorityOpen} high priority SR${highPriorityOpen > 1 ? 's' : ''} remain${highPriorityOpen === 1 ? 's' : ''} open.</strong> Our team is actively working to resolve ${highPriorityOpen === 1 ? 'this request' : 'these requests'} as soon as possible.</p>` : ''}
      ${offlineAssets > 0 ? `<p><strong>${offlineAssets} assets are currently offline or defective.</strong> While not listed here, your account manager can provide a full breakdown on request.</p>` : ''}
      ${eest.html}
      <p>If you have any questions or need to escalate an issue, please reply to this email or submit a new request through the CAMS portal.</p>
      <p>View full dashboard: <a href="${process.env.APP_URL || "https://e-tech-cams.up.railway.app"}">Open CAMS</a></p>
      <p style="color:#666;font-size:12px;">— E-Tech Systems Support</p>
    </div>`;

  return {
    subject: `[CAMS] Monthly Report — ${clientName} — ${dateRangeStr}`,
    html,
    summary: { clientName, srsCreated, srsResolved, openSRs: openSRs.rows.length, highPriorityOpen, totalAssets, onlineAssets, offlineAssets, healthPct: Number(healthPct), eest: eest.status }
  };
}

async function buildAdminReport(range) {
  const { start, end } = range;
  const dateRangeStr = formatDateRange(start, end);

  const clientsResult = await pool.query('SELECT id,name,email FROM clients ORDER BY LOWER(name)');
  const clients = clientsResult.rows;

  const totalCameras = await pool.query('SELECT status FROM cameras');
  const totalDoors = await pool.query('SELECT status FROM doors');
  const totalServers = await pool.query('SELECT status FROM servers');
  const totalSwitches = await pool.query('SELECT status FROM switches');

  const totalAssets = totalCameras.rowCount + totalDoors.rowCount + totalServers.rowCount + totalSwitches.rowCount;
  const onlineAssets = totalCameras.rows.filter(c => c.status === 'Online' || c.status === 'Working').length +
                       totalDoors.rows.filter(d => d.status === 'Online' || d.status === 'Working').length +
                       totalServers.rows.filter(s => s.status === 'Online').length +
                       totalSwitches.rows.filter(s => s.status === 'Online').length;
  const offlineAssets = totalAssets - onlineAssets;
  const healthPct = totalAssets > 0 ? ((onlineAssets / totalAssets) * 100).toFixed(1) : '100.0';

  const allSRsPeriod = await pool.query(
    'SELECT * FROM service_requests WHERE created_at >= $1 AND created_at <= $2 AND NOT is_demo',
    [start.toISOString(), end.toISOString()]
  );
  const srsCreated = allSRsPeriod.rows.length;
  const srsResolved = allSRsPeriod.rows.filter(sr => sr.status === 'Resolved').length;

  const openSRs = await pool.query("SELECT * FROM service_requests WHERE status != 'Resolved' AND NOT is_demo ORDER BY created_at DESC");
  const highPriorityOpen = openSRs.rows.filter(sr => sr.priority === 'High');

  // Fetch client_id + status for every asset once (4 queries total instead of 4-per-client),
  // then group in memory. This replaces the old per-client query loop that ran 4 queries
  // per client per pass (and ran that whole loop twice).
  const allCamerasByClient = await pool.query('SELECT client_id, status FROM cameras');
  const allDoorsByClient = await pool.query('SELECT client_id, status FROM doors');
  const allServersByClient = await pool.query('SELECT client_id, status FROM servers');
  const allSwitchesByClient = await pool.query('SELECT client_id, status FROM switches');

  function groupByClient(rows) {
    const map = {};
    for (const row of rows) {
      if (!map[row.client_id]) map[row.client_id] = [];
      map[row.client_id].push(row);
    }
    return map;
  }
  const camerasByClient = groupByClient(allCamerasByClient.rows);
  const doorsByClient = groupByClient(allDoorsByClient.rows);
  const serversByClient = groupByClient(allServersByClient.rows);
  const switchesByClient = groupByClient(allSwitchesByClient.rows);

  let clientTable = '';
  let lowestHealthClient = null;
  let lowestHealth = 100;

  for (const client of clients) {
    const cCameras = camerasByClient[client.id] || [];
    const cDoors = doorsByClient[client.id] || [];
    const cServers = serversByClient[client.id] || [];
    const cSwitches = switchesByClient[client.id] || [];

    const cTotal = cCameras.length + cDoors.length + cServers.length + cSwitches.length;
    const cOnline = cCameras.filter(c => c.status === 'Online' || c.status === 'Working').length +
                    cDoors.filter(d => d.status === 'Online' || d.status === 'Working').length +
                    cServers.filter(s => s.status === 'Online').length +
                    cSwitches.filter(s => s.status === 'Online').length;
    const cOffline = cTotal - cOnline;
    const cHealthNum = cTotal > 0 ? parseFloat(((cOnline / cTotal) * 100).toFixed(1)) : 100;
    const cHealth = cHealthNum.toFixed(1);

    const cSRsCreated = allSRsPeriod.rows.filter(sr => sr.client_id === client.id).length;
    const cSRsResolved = allSRsPeriod.rows.filter(sr => sr.client_id === client.id && sr.status === 'Resolved').length;
    const cOpen = openSRs.rows.filter(sr => sr.client_id === client.id).length;

    clientTable += `<tr><td>${escapeHtml(client.name)}</td><td>${cTotal}</td><td>${cOnline}</td><td>${cOffline}</td><td>${cHealth}%</td><td>${cSRsCreated}</td><td>${cSRsResolved}</td><td>${cOpen}</td></tr>`;

    if (cHealthNum < lowestHealth) {
      lowestHealth = cHealthNum;
      lowestHealthClient = client.name;
    }
  }

  let hpTable = '';
  if (highPriorityOpen.length > 0) {
    hpTable = `<table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;margin-top:12px;">
      <tr style="background:#f0f0f0;"><th>SR ID</th><th>Client</th><th>Subject</th><th>Assigned</th><th>Created</th></tr>`;
    highPriorityOpen.forEach(sr => {
      const createdDate = new Date(sr.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: '2-digit' });
      hpTable += `<tr><td>${escapeHtml(sr.sr_id)}</td><td>${escapeHtml(sr.client)}</td><td>${escapeHtml(sr.subject)}</td><td>${escapeHtml(sr.assigned_to || 'Unassigned')}</td><td>${createdDate}</td></tr>`;
    });
    hpTable += '</table>';
  }

  const activityLog = await pool.query(
    'SELECT * FROM activity_log WHERE created_at >= $1 AND created_at <= $2 ORDER BY created_at DESC LIMIT 20',
    [start.toISOString(), end.toISOString()]
  );

  let activityTable = '';
  if (activityLog.rows.length > 0) {
    activityTable = `<table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;margin-top:12px;">
      <tr style="background:#f0f0f0;"><th>Date</th><th>User</th><th>Action</th><th>Detail</th></tr>`;
    activityLog.rows.forEach(log => {
      const logDate = new Date(log.created_at).toLocaleDateString('en-GB', { day: '2-digit', month: '2-digit' });
      activityTable += `<tr><td>${logDate}</td><td>${escapeHtml(log.username)}</td><td>${escapeHtml(log.action)}</td><td>${escapeHtml(log.detail)}</td></tr>`;
    });
    activityTable += '</table>';
  }

  const html = `
    <div style="font-family:Arial,sans-serif;max-width:650px;margin:0 auto;">
      <h2 style="color:#1a3a5c;">CAMS Monthly Admin Report</h2>
      <p><strong>Period:</strong> ${dateRangeStr}</p>
      <hr>
      <h3 style="color:#1a3a5c;">Executive Summary</h3>
      <p>Across all <strong>${clients.length} clients</strong>, <strong>${srsCreated} service requests</strong> were created in the last month and <strong>${srsResolved} were resolved</strong>. There are currently <strong>${openSRs.rows.length} open requests</strong>, of which <strong>${highPriorityOpen.length} ${highPriorityOpen.length === 1 ? 'is' : 'are'} high priority</strong> and require immediate action.</p>
      <p>Overall asset health across all clients is <strong>${healthPct}%</strong> — <strong>${onlineAssets} of ${totalAssets} assets</strong> are online and healthy. <strong>${offlineAssets} assets</strong> are currently offline or defective.</p>
      <h3 style="color:#1a3a5c;">Overall Figures</h3>
      <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;">
        <tr style="background:#f0f0f0;"><td><strong>Total Clients</strong></td><td>${clients.length}</td></tr>
        <tr><td><strong>Service Requests Created</strong></td><td>${srsCreated}</td></tr>
        <tr style="background:#f0f0f0;"><td><strong>Service Requests Resolved</strong></td><td>${srsResolved}</td></tr>
        <tr><td><strong>Currently Open SRs</strong></td><td>${openSRs.rows.length}</td></tr>
        <tr style="background:#f0f0f0;"><td><strong>High Priority Open SRs</strong></td><td>${highPriorityOpen.length}</td></tr>
        <tr><td><strong>Total Assets (all clients)</strong></td><td>${totalAssets}</td></tr>
        <tr style="background:#f0f0f0;"><td><strong>Online / Healthy</strong></td><td>${onlineAssets} (${healthPct}%)</td></tr>
        <tr><td><strong>Offline / Defective</strong></td><td>${offlineAssets}</td></tr>
      </table>
      <h3 style="color:#1a3a5c;">Breakdown by Client</h3>
      <table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;">
        <tr style="background:#f0f0f0;"><th>Client</th><th>Assets</th><th>Online</th><th>Offline</th><th>Health</th><th>SRs Created</th><th>Resolved</th><th>Open</th></tr>
        ${clientTable}
      </table>
      ${lowestHealthClient && lowestHealth < 95 ? `<p><strong>${escapeHtml(lowestHealthClient)}</strong> has the lowest asset health at <strong>${lowestHealth}%</strong> and may need additional attention.</p>` : ''}
      ${highPriorityOpen.length > 0 ? `<h3 style="color:#cc0000;">Open High Priority SRs</h3><p>These require immediate action:</p>${hpTable}` : '<p>No high priority SRs are currently open.</p>'}
      ${activityLog.rows.length > 0 ? `<h3 style="color:#1a3a5c;">Notable Activity (Last Month)</h3>${activityTable}` : ''}
      <p>View full dashboard: <a href="${process.env.APP_URL || "https://e-tech-cams.up.railway.app"}">Open CAMS</a></p>
    </div>`;

  return {
    subject: `[CAMS] Monthly Admin Report — ${dateRangeStr}`,
    html,
    summary: { totalClients: clients.length, srsCreated, srsResolved, openSRs: openSRs.rows.length, highPriorityOpen: highPriorityOpen.length, totalAssets, onlineAssets, offlineAssets, healthPct: Number(healthPct) }
  };
}

function buildReport(kind, clientId, range) {
  return kind === 'admin' ? buildAdminReport(range) : buildClientReport(clientId, range);
}

// Sends one stored report to one address. Returns null on success, or the error.
async function sendStoredReport(report, to, token) {
  try {
    if (!token) throw new Error('Shared mailbox not connected');
    // A client user gets the "Change which emails you get" footer (FEAT-010).
    const prefKey = report.kind === 'client' ? 'monthly_report' : (report.kind === 'expiry' && report.client_id ? 'renewals' : null);
    const footer = prefKey ? await emailPrefsFooter(to, prefKey) : '';
    await postGraphMail(to, report.subject, report.html + footer, `Bearer ${token}`);
    return null;
  } catch (err) {
    const error = err.response?.data?.error?.message || err.message || 'Send failed';
    console.error(`Report ${report.id} to ${to} failed:`, error);
    return String(error).slice(0, 500);
  }
}

// One email per recipient via the shared mailbox token, recording a delivery
// row for each (a repeat send to the same address updates its row).
async function sendReport(reportId, recipients, sentBy) {
  const result = await pool.query('SELECT id, subject, html, kind, client_id FROM reports WHERE id=$1', [reportId]);
  const report = result.rows[0];
  if (!report) throw new Error('Report not found');
  const list = normaliseEmails(recipients);
  const token = list.length ? await getValidGraphToken() : null;
  let sent = 0;
  for (const to of list) {
    const error = await sendStoredReport(report, to, token);
    if (!error) sent++;
    await pool.query(
      `INSERT INTO report_deliveries (report_id, recipient, status, error, attempts, sent_by, last_attempt_at)
       VALUES ($1, $2, $3, $4, 1, $5, CURRENT_TIMESTAMP)
       ON CONFLICT (report_id, recipient) DO UPDATE SET status = EXCLUDED.status, error = EXCLUDED.error,
         attempts = report_deliveries.attempts + 1, sent_by = EXCLUDED.sent_by, last_attempt_at = CURRENT_TIMESTAMP`,
      [report.id, to, error ? 'failed' : 'sent', error, sentBy]
    );
  }
  return { sent, total: list.length };
}

async function saveReport(kind, clientId, range, source, createdBy) {
  const built = await buildReport(kind, clientId, range);
  const result = await pool.query(
    `INSERT INTO reports (kind, client_id, period_start, period_end, subject, html, summary, source, created_by)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
    [kind, clientId, range.periodStart, range.periodEnd, built.subject, built.html, JSON.stringify(built.summary), source, createdBy]
  );
  return { id: result.rows[0].id, ...built };
}

// Scheduled report for one client (or the admin report): claim the month via
// the unique index, build, save, send. Returns null if it was already claimed.
async function runScheduledReport(kind, clientId, range, recipients) {
  const claim = await pool.query(
    `INSERT INTO reports (kind, client_id, period_start, period_end, source, created_by)
     VALUES ($1, $2, $3, $4, 'scheduled', 'Scheduled') ON CONFLICT DO NOTHING RETURNING id`,
    [kind, clientId, range.periodStart, range.periodEnd]
  );
  const id = claim.rows[0]?.id;
  if (!id) return null;
  try {
    const built = await buildReport(kind, clientId, range);
    await pool.query('UPDATE reports SET subject=$2, html=$3, summary=$4 WHERE id=$1', [id, built.subject, built.html, JSON.stringify(built.summary)]);
  } catch (err) {
    // Release the claim so the hourly catch-up can try again.
    await pool.query('DELETE FROM reports WHERE id=$1', [id]).catch(() => {});
    throw err;
  }
  return sendReport(id, recipients, 'Scheduled');
}

let monthlyReportsRunning = false;

// The scheduled monthly set: the admin report, then each client with at
// least one recipient.
async function runMonthlyReports(range = previousReportPeriod()) {
  if (!dbConnected) {
    console.log('⚠️ Reports skipped: DB not connected');
    return { sent: false, reason: 'Database not connected' };
  }
  if (monthlyReportsRunning) return { sent: false, reason: 'Monthly reports are already being sent' };
  monthlyReportsRunning = true;
  console.log(`📊 Running monthly reports for ${range.period}...`);
  let clientsEmailed = 0;
  try {
    try {
      const admin = await runScheduledReport('admin', null, range, await adminRecipients());
      if (admin) console.log(`✅ Admin report sent to ${admin.sent} of ${admin.total} recipient(s)`);
    } catch (err) {
      console.error('❌ Admin report failed:', err.message);
    }
    const clients = await pool.query('SELECT id,name FROM clients ORDER BY LOWER(name)');
    for (const client of clients.rows) {
      try {
        const recipients = await clientRecipients(client.id);
        if (!recipients.length) continue;
        const result = await runScheduledReport('client', client.id, range, recipients);
        if (!result) continue;
        clientsEmailed++;
        console.log(`✅ Client report for ${client.name} sent to ${result.sent} of ${result.total} recipient(s)`);
      } catch (err) {
        console.error(`❌ Client report for ${client.name} failed:`, err.message);
      }
    }
    console.log('✅ Monthly reports completed');
    return { sent: true, clientsEmailed };
  } catch (err) {
    console.error('❌ Report generation failed:', err.message);
    return { sent: false, reason: err.message };
  } finally {
    monthlyReportsRunning = false;
  }
}

// After 5:00 PM on the 1st (Jamaica), sends the previous month's scheduled
// reports if they haven't gone yet — e.g. the app was down at 5:00 PM. Only
// months that fell due after stored reports began are caught up.
async function catchUpMonthlyReports(now = new Date()) {
  const range = previousReportPeriod(now);
  const dueAt = monthlyReportDueAt(range.year, range.month);
  if (now < dueAt) return;
  const check = await pool.query(
    `SELECT (SELECT installed_at FROM report_admin_settings WHERE id = 1) AS installed_at,
            EXISTS (SELECT 1 FROM reports WHERE source='scheduled' AND kind='admin' AND period_start=$1) AS done`,
    [range.periodStart]
  );
  const { installed_at, done } = check.rows[0];
  if (done || !installed_at || new Date(installed_at) > dueAt) return;
  console.log(`⏰ Catching up the ${range.period} monthly reports`);
  await runMonthlyReports(range);
}

// Re-sends failed deliveries from the last 48 hours, up to MAX_REPORT_ATTEMPTS
// attempts in all. Each row is claimed by bumping its attempt count first, so
// two app instances never send the same retry. Waits while the mailbox is
// disconnected rather than using up attempts.
async function retryFailedReportDeliveries() {
  const token = await getValidGraphToken();
  if (!token) return;
  const due = await pool.query(
    `SELECT d.id, d.attempts, d.recipient, r.id AS report_id, r.subject, r.html, r.kind, r.client_id
     FROM report_deliveries d JOIN reports r ON r.id = d.report_id
     WHERE d.status = 'failed' AND d.attempts < $1 AND d.created_at > CURRENT_TIMESTAMP - INTERVAL '48 hours'
     ORDER BY d.id`,
    [MAX_REPORT_ATTEMPTS]
  );
  for (const d of due.rows) {
    const claim = await pool.query(
      "UPDATE report_deliveries SET attempts = attempts + 1, last_attempt_at = CURRENT_TIMESTAMP WHERE id=$1 AND status='failed' AND attempts=$2 RETURNING id",
      [d.id, d.attempts]
    );
    if (!claim.rowCount) continue;
    const error = await sendStoredReport({ id: d.report_id, subject: d.subject, html: d.html, kind: d.kind, client_id: d.client_id }, d.recipient, token);
    await pool.query('UPDATE report_deliveries SET status=$2, error=$3 WHERE id=$1', [d.id, error ? 'failed' : 'sent', error]);
  }
}

// ============================================================
// WARRANTY & MSA EXPIRY ALERTS
// ============================================================
// Daily from 8:00 AM Jamaica (the hourly checker below, so a missed 8:00 is
// caught up): any item whose warranty or software MSA is 60 or fewer days away
// gets one alert at 60 days and one at 30, each recorded in
// expiry_alerts_sent against that expiry date — so a changed date starts
// fresh. An item already inside a window gets only its most urgent
// threshold; expired items get nothing. Alerts go out as one digest per
// client plus one staff digest, saved in `reports` as kind 'expiry' and sent
// with sendReport (so deliveries, retries and resends work like reports).

const EXPIRY_HOUR = 8;
const EXPIRY_WINDOW_DAYS = 60;
const EXPIRY_SOURCES = [
  { table: 'cameras', type: 'Camera', column: 'warranty', kind: 'warranty' },
  { table: 'doors', type: 'Door', column: 'controller_warranty_expiry', kind: 'warranty-controller', part: 'controller' },
  { table: 'doors', type: 'Door', column: 'reader_warranty_expiry', kind: 'warranty-reader', part: 'reader' },
  { table: 'doors', type: 'Door', column: 'lock_warranty_expiry', kind: 'warranty-lock', part: 'lock' },
  { table: 'servers', type: 'Server', column: 'warranty_expiry', kind: 'warranty' },
  { table: 'switches', type: 'Switch', column: 'warranty_expiry', kind: 'warranty' },
  { table: 'storage', type: 'Storage device', column: 'warranty_expiry', kind: 'warranty' },
  { table: 'intrusion', type: 'Intrusion point', column: 'warranty_expiry', kind: 'warranty' },
  { table: 'stations', type: 'Station', column: 'warranty_expiry', kind: 'warranty' },
  { table: 'monitors', type: 'Monitor', column: 'warranty_expiry', kind: 'warranty' },
  // Software MSA Expires (warranty_expiry). MSA Start (expiry_date) is a start
  // date, not an expiry, so it isn't checked.
  { table: 'software', type: 'Software', column: 'warranty_expiry', kind: 'warranty', label: 'MSA expires' },
];

function ymdString(y, m, d) {
  const date = new Date(Date.UTC(y, m - 1, d));
  if (y < 1900 || y > 2200 || date.getUTCFullYear() !== y || date.getUTCMonth() !== m - 1 || date.getUTCDate() !== d) return null;
  return `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`;
}

// 'YYYY-MM-DD' from a date or timestamp column, or text typed in as
// 2027-03-12, 12/03/2027 (day first unless that's impossible) or
// 12 March 2027. Anything else is null.
function parseExpiryDate(value) {
  const s = String(value).trim();
  let m = /^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:$|[T\s])/.exec(s);
  if (m) return ymdString(+m[1], +m[2], +m[3]);
  m = /^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/.exec(s);
  if (m) return +m[2] > 12 ? ymdString(+m[3], +m[1], +m[2]) : ymdString(+m[3], +m[2], +m[1]);
  if (/[a-z]{3}/i.test(s) && /\d{4}/.test(s)) {
    const t = new Date(s);
    if (!isNaN(t)) return ymdString(t.getFullYear(), t.getMonth() + 1, t.getDate());
  }
  return null;
}

function daysUntil(fromYmd, toYmd) {
  return Math.round((Date.parse(toYmd + 'T00:00:00Z') - Date.parse(fromYmd + 'T00:00:00Z')) / 86400000);
}

function jamaicaToday(now = new Date()) {
  const j = jamaicaParts(now);
  return ymdString(j.year, j.month, j.day);
}

function formatYmd(ymd) {
  return new Date(ymd + 'T12:00:00Z').toLocaleDateString('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'long', year: 'numeric' });
}

// Every warranty and MSA expiry date that parses, with days left from today.
// Rows are read as JSON so a missing column or a text date never breaks it.
async function loadExpiryItems(today) {
  const clients = await pool.query('SELECT id, name FROM clients');
  const clientNames = Object.fromEntries(clients.rows.map(c => [c.id, c.name]));
  const rowsByTable = {};
  const items = [];
  let skipped = 0;
  for (const src of EXPIRY_SOURCES) {
    if (!rowsByTable[src.table]) {
      try {
        rowsByTable[src.table] = (await pool.query(`SELECT to_jsonb(t) AS r FROM ${src.table} t`)).rows.map(x => x.r);
      } catch (err) {
        console.error(`⚠️ Expiry check could not read ${src.table}:`, err.message);
        rowsByTable[src.table] = [];
      }
    }
    for (const r of rowsByTable[src.table]) {
      const raw = r[src.column];
      if (raw == null || String(raw).trim() === '') continue;
      const expiry = parseExpiryDate(raw);
      if (!expiry) { skipped++; continue; }
      items.push({
        asset_table: src.table, asset_id: r.id, client_id: r.client_id ?? null,
        client_name: clientNames[r.client_id] || r.client || 'Unknown client',
        name: (r.name || `${src.type} #${r.id}`) + (src.part ? ` — ${src.part} warranty` : ''), type: src.type, site: r.zone || r.site || '',
        kind: src.kind, label: src.label || 'Warranty', expiry_date: expiry, days_left: daysUntil(today, expiry)
      });
    }
  }
  if (skipped) console.log(`⚠️ Expiry check skipped ${skipped} date${skipped === 1 ? '' : 's'} it couldn't read`);
  return { items, skipped };
}

function sortExpiryItems(items) {
  return items.sort((a, b) => a.days_left - b.days_left || a.client_name.localeCompare(b.client_name) || a.name.localeCompare(b.name));
}

function expiryTableHtml(items) {
  let html = `<table border="1" cellpadding="8" cellspacing="0" style="border-collapse:collapse;width:100%;margin-top:12px;">
      <tr style="background:#f0f0f0;"><th>Name</th><th>Type</th><th>Site</th><th>Expiring</th><th>Expiry date</th><th>Days left</th></tr>`;
  for (const i of items) {
    html += `<tr><td>${escapeHtml(i.name)}</td><td>${escapeHtml(i.type)}</td><td>${escapeHtml(i.site || '—')}</td><td>${escapeHtml(i.label)}</td><td>${escapeHtml(formatYmd(i.expiry_date))}</td><td>${i.days_left === 0 ? 'Today' : i.days_left}</td></tr>`;
  }
  return html + '</table>';
}

function buildExpiryDigest(clientName, items, today) {
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  let body;
  if (clientName) {
    body = `<p><strong>Client:</strong> ${escapeHtml(clientName)}</p>
      <p>These warranties and MSAs expire soon:</p>
      ${expiryTableHtml(items)}`;
  } else {
    const groups = {};
    for (const i of items) (groups[i.client_name] = groups[i.client_name] || []).push(i);
    body = `<p>Warranties and MSAs reaching 60 or 30 days left today, across all clients:</p>` +
      Object.keys(groups).sort((a, b) => a.localeCompare(b)).map(name => `<h3 style="color:#1a3a5c;">${escapeHtml(name)}</h3>${expiryTableHtml(groups[name])}`).join('');
  }
  const html = `
    <div style="font-family:Arial,sans-serif;max-width:650px;margin:0 auto;">
      <h2 style="color:#1a3a5c;">Warranty &amp; MSA reminders</h2>
      <p><strong>Date:</strong> ${escapeHtml(formatYmd(today))}</p>
      ${body}
      <p>Contact E-Tech to discuss renewals.</p>
      <p>View full dashboard: <a href="${escapeHtml(appUrl)}">Open CAMS</a></p>
      <p style="color:#666;font-size:12px;">— E-Tech Systems Support</p>
    </div>`;
  return {
    subject: `[CAMS] Warranty & MSA reminders — ${clientName || 'All clients'}`,
    html,
    summary: { date: today, items: items.length, warranty: items.filter(i => i.label === 'Warranty').length, msa: items.filter(i => i.label === 'MSA expires').length }
  };
}

// Saves a scheduled expiry digest (claimed through the unique index, so one
// per client per day) and sends it. Returns the report id, or null.
async function saveExpiryDigest(clientId, clientName, items, today, recipients) {
  const built = buildExpiryDigest(clientName, items, today);
  const claim = await pool.query(
    `INSERT INTO reports (kind, client_id, period_start, period_end, subject, html, summary, source, created_by)
     VALUES ('expiry', $1, $2, $2, $3, $4, $5, 'scheduled', 'Scheduled') ON CONFLICT DO NOTHING RETURNING id`,
    [clientId, today, built.subject, built.html, JSON.stringify(built.summary)]
  );
  const id = claim.rows[0]?.id;
  if (!id) return null;
  await sendReport(id, recipients, 'Scheduled');
  return id;
}

let expiryAlertsRunning = false;

async function runExpiryAlerts(now = new Date()) {
  if (!dbConnected || expiryAlertsRunning || jamaicaParts(now).hour < EXPIRY_HOUR) return null;
  const today = jamaicaToday(now);
  // Claim today, so the check runs once a day across restarts and instances.
  const claim = await pool.query(
    'UPDATE report_admin_settings SET expiry_last_run=$1 WHERE id=1 AND (expiry_last_run IS NULL OR expiry_last_run < $1::date) RETURNING id',
    [today]
  );
  if (!claim.rowCount) return null;
  expiryAlertsRunning = true;
  try {
    const { items } = await loadExpiryItems(today);
    const inWindow = items.filter(i => i.days_left >= 0 && i.days_left <= EXPIRY_WINDOW_DAYS);
    const already = await pool.query(
      "SELECT asset_table, asset_id, kind, to_char(expiry_date, 'YYYY-MM-DD') AS expiry_date, threshold FROM expiry_alerts_sent WHERE expiry_date >= $1::date",
      [today]
    );
    const key = (i, t) => [i.asset_table, i.asset_id, i.kind, i.expiry_date, t].join('|');
    const sentKeys = new Set(already.rows.map(r => key(r, r.threshold)));
    // A door alert sent before the per-part split covers each part with that date.
    for (const r of already.rows) {
      if (r.asset_table === 'doors' && r.kind === 'warranty') {
        for (const k of ['warranty-controller', 'warranty-reader', 'warranty-lock']) sentKeys.add(key({ ...r, kind: k }, r.threshold));
      }
    }
    const due = sortExpiryItems(inWindow.filter(i => !sentKeys.has(key(i, i.days_left <= 30 ? 30 : 60))));
    if (!due.length) return { items: 0 };

    const byClient = {};
    for (const i of due) if (i.client_id != null) (byClient[i.client_id] = byClient[i.client_id] || []).push(i);
    const optedOut = new Set((await pool.query('SELECT client_id FROM client_report_settings WHERE expiry_alerts = FALSE')).rows.map(r => r.client_id));
    let clientDigests = 0;
    for (const clientId of Object.keys(byClient).map(Number)) {
      if (optedOut.has(clientId)) continue;
      try {
        const recipients = await clientRecipients(clientId, 'renewals');
        if (!recipients.length) continue;
        if (await saveExpiryDigest(clientId, byClient[clientId][0].client_name, byClient[clientId], today, recipients)) clientDigests++;
      } catch (err) {
        console.error(`❌ Expiry digest for client ${clientId} failed:`, err.message);
      }
    }
    const staffReportId = await saveExpiryDigest(null, null, due, today, await adminRecipients());

    // Record the alert; an item that went straight to 30 days also counts as
    // alerted at 60, so it never gets a late 60-day alert.
    for (const i of due) {
      const thresholds = i.days_left <= 30 ? [30, 60] : [60];
      for (const t of thresholds) {
        await pool.query(
          `INSERT INTO expiry_alerts_sent (asset_table, asset_id, kind, expiry_date, threshold, report_id)
           VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING`,
          [i.asset_table, i.asset_id, i.kind, i.expiry_date, t, staffReportId]
        );
      }
    }
    console.log(`✅ Expiry alerts: ${due.length} item(s), ${clientDigests} client digest(s)`);
    return { items: due.length, clientDigests };
  } finally {
    expiryAlertsRunning = false;
  }
}

// FEAT-011: a client without an active Maintenance SLA gets one short email
// 7 days before its earliest recommended service date: the sites and devices
// due, a "Schedule a service" button (a new maintenance request in the portal)
// and "reply to arrange it". To the client's contact email (set from
// Operations Center's primary contact), else its client admins; once per
// client per due date; never for demo clients or anyone who turned
// "Service reminders" off. No prices.
const SERVICE_NUDGE_DAYS = 7;
let serviceNudgesRunning = false;
const nudgeDate = ymd => { const [y, m, d] = String(ymd).split('-').map(Number); return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }); };
function buildServiceNudge(sites) {
  const appUrl = process.env.APP_URL || 'https://e-tech-cams.up.railway.app';
  const line = s => `<li><b>${escapeHtml(s.site)}</b>: ${s.count} device${s.count === 1 ? '' : 's'}, due ${escapeHtml(nudgeDate(s.due))}</li>`;
  return `<div style="font-family:Segoe UI,Arial,sans-serif;font-size:14px;color:#1f2937;line-height:1.5;">
<p>Hello,</p>
<p>Your next recommended service is coming up:</p>
<ul>${sites.map(line).join('')}</ul>
<p><a href="${appUrl}/?schedule=service" style="display:inline-block;background:#2563eb;color:#ffffff;text-decoration:none;padding:10px 18px;border-radius:6px;font-weight:600;">Schedule a service</a></p>
<p>Or reply to this email to arrange it.</p>
<p>E-Tech Systems Support</p>
</div>`;
}
async function runServiceNudges(now = new Date()) {
  if (!dbConnected || serviceNudgesRunning || jamaicaParts(now).hour < EXPIRY_HOUR) return null;
  serviceNudgesRunning = true;
  try {
    const today = jamaicaToday(now);
    const union = SERVICE_DUE_TABLES.map(t => `SELECT client_id, zone::text AS zone, to_char(next_service_due,'YYYY-MM-DD') AS due FROM ${t} WHERE next_service_due BETWEEN $1::date AND $1::date + ${SERVICE_NUDGE_DAYS}`).join(' UNION ALL ');
    const rows = (await pool.query(
      `SELECT d.client_id, d.zone, d.due FROM (${union}) d JOIN clients c ON c.id = d.client_id
       WHERE NOT (c.maintenance_sla AND (c.sla_end IS NULL OR c.sla_end >= $1::date)) AND NOT COALESCE(c.portal_demo, false)`, [today])).rows;
    const byClient = new Map();
    for (const r of rows) (byClient.get(r.client_id) || byClient.set(r.client_id, []).get(r.client_id)).push(r);
    let sent = 0;
    let token = null;
    for (const [clientId, list] of byClient) {
      const due = list.map(r => r.due).sort()[0];
      if ((await pool.query('SELECT 1 FROM service_nudges_sent WHERE client_id=$1 AND due_date=$2', [clientId, due])).rowCount) continue;
      const c = (await pool.query('SELECT name, email FROM clients WHERE id=$1', [clientId])).rows[0];
      const contact = normaliseEmails([c && c.email]);
      const base = contact.length ? contact : (await pool.query("SELECT LOWER(email) AS email FROM users WHERE client_id=$1 AND role='client_admin' AND status='active'", [clientId])).rows.map(u => u.email);
      const to = await filterByEmailPref(base, 'service_reminders');
      if (!to.length) continue;
      if (!token) { token = await getValidGraphToken().catch(() => null); if (!token) return { sent, error: 'Shared mailbox not connected' }; }
      // Claim before sending, so two instances never both send it.
      if (!(await pool.query('INSERT INTO service_nudges_sent (client_id, due_date, recipients) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING client_id', [clientId, due, to.join(', ')])).rowCount) continue;
      const sites = new Map();
      for (const r of list) {
        const k = r.zone || 'No site';
        const s = sites.get(k) || { site: k, count: 0, due: r.due };
        s.count++; if (r.due < s.due) s.due = r.due;
        sites.set(k, s);
      }
      const html = buildServiceNudge([...sites.values()].sort((a, b) => a.due.localeCompare(b.due) || a.site.localeCompare(b.site)));
      let ok = 0;
      for (const addr of to) {
        try { await postGraphMail(addr, 'Time to schedule your next service', html + await emailPrefsFooter(addr, 'service_reminders'), `Bearer ${token}`); ok++; }
        catch (err) { console.error(`Service reminder to a contact of client ${clientId} failed:`, err.response?.data?.error?.message || err.message); }
      }
      if (!ok) { await pool.query('DELETE FROM service_nudges_sent WHERE client_id=$1 AND due_date=$2', [clientId, due]); continue; }
      sent++;
      await logActivity(clientId, 'CAMS', 'Emailed', `Service reminder sent for the service due ${nudgeDate(due)}`);
    }
    if (sent) console.log(`✅ Service reminders: ${sent} client(s)`);
    return { sent };
  } finally {
    serviceNudgesRunning = false;
  }
}

async function runReportMaintenance() {
  if (!dbConnected) return;
  try {
    await runServiceNudges();
  } catch (err) {
    console.error('❌ Service reminders failed:', err.message);
  }
  try {
    await catchUpMonthlyReports();
  } catch (err) {
    console.error('❌ Monthly report catch-up failed:', err.message);
  }
  try {
    await runExpiryAlerts();
  } catch (err) {
    console.error('❌ Expiry alerts failed:', err.message);
  }
  try {
    await retryFailedReportDeliveries();
  } catch (err) {
    console.error('❌ Report retries failed:', err.message);
  }
}

// 5:00 PM Jamaica time on the 1st of every month — by then the previous
// calendar month has fully ended.
cron.schedule('0 17 1 * *', () => {
  runMonthlyReports();
}, {
  timezone: REPORT_TZ
});

// Hourly: catch up a missed monthly send and retry failed deliveries.
cron.schedule('0 * * * *', () => {
  runReportMaintenance();
}, {
  timezone: REPORT_TZ
});

console.log('📅 Monthly reports scheduled: 1st of each month at 5:00 PM Jamaica time');

// One-time (or re-run if it ever fully lapses) setup: exchange an
// authorization code for the shared mailbox's first access+refresh token
// pair. After this, the app refreshes itself automatically forever.
// Dedicated redirect target for connecting the shared mailbox — deliberately
// NOT the app's homepage, since that page's own Microsoft-login code was
// silently grabbing the ?code= parameter for its own unrelated login flow
// before a human ever got a chance to see or copy it. This route captures
// the code and completes the whole exchange itself — no copy/paste needed.
// PKCE helpers — same technique the app's own frontend login already uses,
// just needed server-side now too since Azure AD requires it for this kind
// of browser redirect flow.
function base64URLEncode(buffer) {
  return buffer.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
// state -> { verifier, expires }: each sign-in started here must come back
// with its own state within 10 minutes. In memory: a rare, one-off action.
const pendingGraphAuth = new Map();
const GRAPH_AUTH_TTL_MS = 10 * 60 * 1000;
function graphAuthPage(title, message) {
  return `<html><body style="font-family:sans-serif;padding:40px;"><h2>${escapeHtml(title)}</h2>${message ? `<p>${escapeHtml(message)}</p>` : ''}</body></html>`;
}

// Visit this URL directly (no manual URL-building needed) to start connecting
// the shared mailbox. Generates the required PKCE challenge and redirects to
// Microsoft automatically.
app.get('/api/admin/graph-auth/start', (req, res) => {
  const verifier = base64URLEncode(crypto.randomBytes(32));
  const state = base64URLEncode(crypto.randomBytes(24));
  const now = Date.now();
  for (const [s, p] of pendingGraphAuth) if (p.expires <= now) pendingGraphAuth.delete(s);
  pendingGraphAuth.set(state, { verifier, expires: now + GRAPH_AUTH_TTL_MS });
  const challenge = base64URLEncode(crypto.createHash('sha256').update(verifier).digest());
  const redirectUri = `${req.protocol}://${req.get('host')}/api/admin/graph-auth/callback`;
  const authUrl = `https://login.microsoftonline.com/${MS_TENANT_ID_SERVER}/oauth2/v2.0/authorize?` +
    `client_id=${MS_CLIENT_ID_SERVER}&response_type=code&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&scope=${encodeURIComponent(GRAPH_SCOPES)}&response_mode=query` +
    `&code_challenge=${challenge}&code_challenge_method=S256&state=${encodeURIComponent(state)}`;
  res.redirect(authUrl);
});

app.get('/api/admin/graph-auth/callback', async (req, res) => {
  const { code, error, error_description, state } = req.query;
  const redirectUri = `${req.protocol}://${req.get('host')}/api/admin/graph-auth/callback`;

  const pending = typeof state === 'string' ? pendingGraphAuth.get(state) : null;
  if (pending) pendingGraphAuth.delete(state);
  if (!pending || pending.expires <= Date.now()) {
    return res.status(400).send(graphAuthPage('❌ Sign-in link expired or invalid', 'Start connecting the mailbox again.'));
  }
  if (error) {
    return res.send(graphAuthPage('❌ Microsoft returned an error', `${error}: ${error_description || ''}`));
  }
  if (!code) {
    return res.send(graphAuthPage('No authorization code received'));
  }

  try {
    const response = await axios.post(
      `https://login.microsoftonline.com/${MS_TENANT_ID_SERVER}/oauth2/v2.0/token`,
      new URLSearchParams({
        client_id: MS_CLIENT_ID_SERVER,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        scope: GRAPH_SCOPES,
        code_verifier: pending.verifier
      }),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );
    const { access_token, refresh_token, expires_in } = response.data;
    if (!refresh_token) {
      return res.send(graphAuthPage('⚠️ No refresh_token returned', 'Make sure the sign-in request included the offline_access scope.'));
    }
    // Only the shared mailbox's own tokens are saved.
    const me = (await axios.get('https://graph.microsoft.com/v1.0/me', { headers: { Authorization: `Bearer ${access_token}` } })).data;
    const signedIn = String(me?.mail || me?.userPrincipalName || '').trim().toLowerCase();
    if (signedIn !== SHARED_MAILBOX.toLowerCase()) {
      return res.status(403).send(graphAuthPage(`Sign in as ${SHARED_MAILBOX}`, `You signed in as ${signedIn || 'an unknown account'}. Nothing was saved.`));
    }
    await saveGraphAuth(access_token, refresh_token, expires_in);
    res.send(graphAuthPage('✅ Shared mailbox connected', 'Reports will now refresh their own Graph access automatically. You can close this tab.'));
  } catch (err) {
    res.send(graphAuthPage('❌ Token exchange failed', err.response?.data?.error_description || err.message));
  }
});

app.post('/api/admin/graph-auth/connect', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  const { code, redirectUri } = req.body;
  if (!code || !redirectUri) return res.status(400).json({ error: 'code and redirectUri are required' });
  try {
    const response = await axios.post(
      `https://login.microsoftonline.com/${MS_TENANT_ID_SERVER}/oauth2/v2.0/token`,
      new URLSearchParams({
        client_id: MS_CLIENT_ID_SERVER,
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        scope: GRAPH_SCOPES
      }),
      { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }
    );
    const { access_token, refresh_token, expires_in } = response.data;
    if (!refresh_token) {
      return res.status(400).json({ error: 'Microsoft did not return a refresh_token — make sure the authorization request included the offline_access scope' });
    }
    await saveGraphAuth(access_token, refresh_token, expires_in);
    res.json({ success: true, message: 'Shared mailbox connected — reports will now refresh their own access automatically' });
  } catch (err) {
    res.status(500).json({ error: err.response?.data?.error_description || err.message });
  }
});

async function graphAuthStatus() {
  const stored = await getStoredGraphAuth();
  if (!stored || !stored.access_token) return { connected: false };
  return { connected: true, expiresAt: stored.expires_at, hasRefreshToken: !!stored.refresh_token };
}

app.get('/api/admin/graph-auth/status', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  res.json(await graphAuthStatus());
});

// ============================================================
// REPORTS API
// ============================================================

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

function parseReportId(v) {
  return /^\d{1,9}$/.test(String(v)) ? Number(v) : null;
}

function reportPeriodLabel(range) {
  return range.start.toLocaleDateString('en-GB', { month: 'long', year: 'numeric' });
}

const REPORT_STATUS_SQL = `CASE WHEN COALESCE(d.total, 0) = 0 THEN 'not_sent' WHEN d.sent = d.total THEN 'sent' WHEN d.sent = 0 THEN 'failed' ELSE 'partial' END`;
const REPORT_STATUSES = ['sent', 'partial', 'failed', 'not_sent'];

async function loadReport(id) {
  const result = await pool.query(
    `SELECT r.id, r.kind, r.client_id, c.name AS client_name, to_char(r.period_start, 'YYYY-MM-DD') AS period_start,
            to_char(r.period_end, 'YYYY-MM-DD') AS period_end, r.subject, r.html, r.summary, r.source, r.created_by, r.created_at
     FROM reports r LEFT JOIN clients c ON c.id = r.client_id WHERE r.id = $1`,
    [id]
  );
  if (!result.rows[0]) return null;
  const deliveries = await pool.query(
    'SELECT id, recipient, status, error, attempts, sent_by, last_attempt_at, created_at FROM report_deliveries WHERE report_id=$1 ORDER BY created_at, id',
    [id]
  );
  return { ...result.rows[0], deliveries: deliveries.rows };
}

// Manual reports for one past month: the admin report and/or the given
// clients, each saved and, if send is set, emailed to its current recipients.
async function generateReports({ range, clients, includeAdmin, send, createdBy, skipClientsWithoutRecipients }) {
  const created = [];
  if (includeAdmin) {
    const report = await saveReport('admin', null, range, 'manual', createdBy);
    const delivery = send ? await sendReport(report.id, await adminRecipients(), createdBy) : null;
    created.push({ ...report, kind: 'admin', client_id: null, client_name: null, period_start: range.periodStart, delivery });
  }
  for (const client of clients) {
    const recipients = await clientRecipients(client.id);
    if (skipClientsWithoutRecipients && !recipients.length) continue;
    const report = await saveReport('client', client.id, range, 'manual', createdBy);
    const delivery = send ? await sendReport(report.id, recipients, createdBy) : null;
    created.push({ ...report, kind: 'client', client_id: client.id, client_name: client.name, period_start: range.periodStart, delivery });
  }
  return created;
}

app.get('/api/reports', authMiddleware, requireAdmin, async (req, res) => {
  const where = [], params = [];
  const { month, kind, client_id, status } = req.query;
  if (month) {
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) return res.status(400).json({ error: 'month must be YYYY-MM' });
    params.push(`${month}-01`); where.push(`period_start = $${params.length}::date`);
  }
  if (kind) {
    if (!['admin', 'client', 'expiry'].includes(kind)) return res.status(400).json({ error: 'kind must be admin, client or expiry' });
    params.push(kind); where.push(`kind = $${params.length}`);
  }
  if (client_id) {
    const id = parseReportId(client_id);
    if (!id) return res.status(400).json({ error: 'Invalid client_id' });
    params.push(id); where.push(`client_id = $${params.length}`);
  }
  if (status) {
    if (!REPORT_STATUSES.includes(status)) return res.status(400).json({ error: 'Invalid status' });
    params.push(status); where.push(`status = $${params.length}`);
  }
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const pageSize = Math.min(100, Math.max(1, parseInt(req.query.page_size, 10) || 25));
  params.push(pageSize, (page - 1) * pageSize);
  try {
    const result = await pool.query(
      `SELECT *, COUNT(*) OVER()::int AS full_count FROM (
         SELECT r.id, r.kind, r.client_id, c.name AS client_name, r.period_start, to_char(r.period_start, 'YYYY-MM-DD') AS period,
                r.subject, r.source, r.created_by, r.created_at, COALESCE(d.sent, 0)::int AS sent, COALESCE(d.total, 0)::int AS total,
                ${REPORT_STATUS_SQL} AS status
         FROM reports r
         LEFT JOIN clients c ON c.id = r.client_id
         LEFT JOIN (SELECT report_id, COUNT(*) AS total, COUNT(*) FILTER (WHERE status = 'sent') AS sent FROM report_deliveries GROUP BY report_id) d ON d.report_id = r.id
       ) x ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
       ORDER BY created_at DESC, id DESC LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params
    );
    const total = result.rows[0]?.full_count || 0;
    const reports = result.rows.map(({ full_count, period_start, period, ...r }) => ({ ...r, period_start: period }));
    res.json({ reports, total, page, pageSize });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/reports/overview', authMiddleware, requireAdmin, async (req, res) => {
  try {
    const last = await pool.query(
      `SELECT to_char(period_start, 'YYYY-MM-DD') AS period_start, MIN(created_at) AS at FROM reports
       WHERE source = 'scheduled' AND kind IN ('admin', 'client') GROUP BY period_start ORDER BY period_start DESC LIMIT 1`
    );
    let lastReport = null;
    if (last.rows[0]) {
      const counts = await pool.query(
        `SELECT COUNT(*)::int AS total, COUNT(*) FILTER (WHERE d.status = 'sent')::int AS sent, COUNT(*) FILTER (WHERE d.status = 'failed')::int AS failed
         FROM report_deliveries d JOIN reports r ON r.id = d.report_id WHERE r.source = 'scheduled' AND r.kind IN ('admin', 'client') AND r.period_start = $1::date`,
        [last.rows[0].period_start]
      );
      lastReport = { ...last.rows[0], ...counts.rows[0] };
    }
    const failures = await pool.query(
      `SELECT COUNT(*)::int AS failures_30d,
              COUNT(*) FILTER (WHERE d.last_attempt_at > CURRENT_TIMESTAMP - INTERVAL '7 days')::int AS failures_7d,
              COUNT(*) FILTER (WHERE d.last_attempt_at > CURRENT_TIMESTAMP - INTERVAL '7 days' AND r.source = 'scheduled')::int AS scheduled_failures_7d
       FROM report_deliveries d JOIN reports r ON r.id = d.report_id
       WHERE d.status = 'failed' AND d.last_attempt_at > CURRENT_TIMESTAMP - INTERVAL '30 days'`
    );
    res.json({
      last: lastReport,
      next_at: nextMonthlyReportAt().toISOString(),
      mailbox: await graphAuthStatus(),
      ...failures.rows[0]
    });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/reports/generate', authMiddleware, requireAdmin, async (req, res) => {
  const { period, client_ids, include_admin, send } = req.body || {};
  const m = /^(\d{4})-(0[1-9]|1[0-2])$/.exec(String(period || ''));
  if (!m || Number(m[1]) < 2000) return res.status(400).json({ error: 'Pick a month (YYYY-MM).' });
  const now = jamaicaParts();
  if (Number(m[1]) * 12 + Number(m[2]) >= now.year * 12 + now.month) {
    return res.status(400).json({ error: 'Reports can only be made for a month that has ended.' });
  }
  try {
    let clients = [];
    if (client_ids === 'all') {
      clients = (await pool.query('SELECT id, name FROM clients ORDER BY LOWER(name)')).rows;
    } else if (Array.isArray(client_ids)) {
      const ids = [...new Set(client_ids.map(parseReportId))];
      if (ids.some(id => !id)) return res.status(400).json({ error: 'Invalid client id.' });
      clients = ids.length ? (await pool.query('SELECT id, name FROM clients WHERE id = ANY($1::int[]) ORDER BY LOWER(name)', [ids])).rows : [];
      if (clients.length !== ids.length) return res.status(400).json({ error: 'Unknown client id.' });
    } else if (client_ids != null) {
      return res.status(400).json({ error: "client_ids must be a list of ids or 'all'." });
    }
    if (!clients.length && include_admin !== true) return res.status(400).json({ error: 'Choose at least one client or the admin report.' });

    const range = getMonthRange(Number(m[1]), Number(m[2]));
    const reports = await generateReports({ range, clients, includeAdmin: include_admin === true, send: send === true, createdBy: req.user.username });
    const names = reports.map(r => r.kind === 'admin' ? 'admin' : r.client_name).join(', ');
    const failed = reports.reduce((n, r) => n + (r.delivery ? r.delivery.total - r.delivery.sent : 0), 0);
    await logActivity(1, req.user.username, 'Report', `${send === true ? 'Generated and sent' : 'Generated (not sent)'} ${reportPeriodLabel(range)} report${reports.length === 1 ? '' : 's'}: ${names}` + (failed ? ` — ${failed} deliver${failed === 1 ? 'y' : 'ies'} failed` : ''));
    res.json({ reports });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Every warranty or MSA expiring within 60 days, across all clients.
app.get('/api/reports/expiring', authMiddleware, requireAdmin, async (req, res) => {
  try {
    const { items, skipped } = await loadExpiryItems(jamaicaToday());
    res.json({ items: sortExpiryItems(items.filter(i => i.days_left >= 0 && i.days_left <= EXPIRY_WINDOW_DAYS)), skipped });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/reports/:id', authMiddleware, requireAdmin, async (req, res) => {
  const id = parseReportId(req.params.id);
  if (!id) return res.status(404).json({ error: 'Report not found' });
  try {
    const report = await loadReport(id);
    if (!report) return res.status(404).json({ error: 'Report not found' });
    res.json(report);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/reports/:id/send', authMiddleware, requireAdmin, async (req, res) => {
  const id = parseReportId(req.params.id);
  if (!id) return res.status(404).json({ error: 'Report not found' });
  const { mode, extra } = req.body || {};
  if (!['all', 'failed', 'extra'].includes(mode)) return res.status(400).json({ error: "mode must be 'all', 'failed' or 'extra'" });
  try {
    const report = await loadReport(id);
    if (!report) return res.status(404).json({ error: 'Report not found' });
    let recipients;
    if (mode === 'extra') {
      const v = validateReportEmails(extra);
      if (v.error) return res.status(400).json({ error: v.error });
      recipients = v.emails;
    } else if (mode === 'failed') {
      recipients = report.deliveries.filter(d => d.status === 'failed').map(d => d.recipient);
    } else {
      // Everyone it went to before; a report never sent goes to the current recipients.
      recipients = report.deliveries.length ? report.deliveries.map(d => d.recipient)
        : report.client_id ? await clientRecipients(report.client_id) : await adminRecipients();
    }
    if (!recipients.length) return res.status(400).json({ error: mode === 'failed' ? 'No failed recipients to retry.' : 'No recipients to send to.' });
    const result = await sendReport(id, recipients, req.user.username);
    const label = mode === 'failed' ? 'Resent failed deliveries of' : mode === 'extra' ? 'Sent' : report.deliveries.length ? 'Resent' : 'Sent';
    await logActivity(report.client_id || 1, req.user.username, 'Report', `${label} "${report.subject}"${mode === 'extra' ? ' to ' + recipients.join(', ') : ''} — ${result.sent} of ${result.total} sent`);
    res.json({ ...result, report: await loadReport(id) });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Kept for existing callers: the previous month's admin report and every
// client with recipients, generated and sent like a manual report.
app.post('/api/reports/run', authMiddleware, requireAdmin, async (req, res) => {
  try {
    const clients = (await pool.query('SELECT id, name FROM clients ORDER BY LOWER(name)')).rows;
    const range = previousReportPeriod();
    const reports = await generateReports({ range, clients, includeAdmin: true, send: true, createdBy: req.user.username, skipClientsWithoutRecipients: true });
    const clientsEmailed = reports.filter(r => r.kind === 'client').length;
    const failed = reports.reduce((n, r) => n + r.delivery.total - r.delivery.sent, 0);
    await logActivity(1, req.user.username, 'Report', `Generated and sent ${reportPeriodLabel(range)} reports: admin + ${clientsEmailed} client(s)` + (failed ? ` — ${failed} deliver${failed === 1 ? 'y' : 'ies'} failed` : ''));
    if (!failed) {
      res.json({ success: true, message: `Reports actually sent to admin + ${clientsEmailed} client(s)` });
    } else {
      res.status(200).json({ success: false, message: 'Some reports were NOT sent', reason: `${failed} deliver${failed === 1 ? 'y' : 'ies'} failed — they are retried hourly; see Tools → Reports` });
    }
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

async function loadClientReportSettings(clientId) {
  const result = await pool.query(
    `SELECT c.id, c.name, c.email, s.enabled, s.include_users, s.excluded_user_ids, s.extra_recipients, s.expiry_alerts
     FROM clients c LEFT JOIN client_report_settings s ON s.client_id = c.id WHERE c.id = $1`,
    [clientId]
  );
  const row = result.rows[0];
  if (!row) return null;
  const users = await pool.query("SELECT id, email, role FROM users WHERE client_id=$1 AND status='active' ORDER BY LOWER(email)", [clientId]);
  return {
    client_id: row.id, client_name: row.name, contact_email: row.email || '',
    enabled: row.enabled !== false, include_users: row.include_users !== false, expiry_alerts: row.expiry_alerts !== false,
    excluded_user_ids: row.excluded_user_ids || [], extra_recipients: row.extra_recipients || [],
    users: users.rows, recipients: await clientRecipients(clientId)
  };
}

async function loadAdminReportSettings() {
  return { always: [ADMIN_EMAIL], extra_recipients: await adminReportExtras(), recipients: await adminRecipients() };
}

app.get('/api/report-settings/admin', authMiddleware, requireAdmin, async (req, res) => {
  try { res.json(await loadAdminReportSettings()); } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/report-settings/admin', authMiddleware, requireAdmin, async (req, res) => {
  const v = validateReportEmails((req.body || {}).extra_recipients);
  if (v.error) return res.status(400).json({ error: v.error });
  const extras = v.emails.filter(e => e !== ADMIN_EMAIL.toLowerCase());
  try {
    await pool.query(
      `INSERT INTO report_admin_settings (id, extra_recipients, updated_at) VALUES (1, $1, CURRENT_TIMESTAMP)
       ON CONFLICT (id) DO UPDATE SET extra_recipients = $1, updated_at = CURRENT_TIMESTAMP`,
      [extras]
    );
    await logActivity(1, req.user.username, 'Report', `Admin report extra recipients set to ${extras.length ? extras.join(', ') : 'none'}`);
    res.json(await loadAdminReportSettings());
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/report-settings/:clientId', authMiddleware, requireAdmin, async (req, res) => {
  const id = parseReportId(req.params.clientId);
  if (!id) return res.status(404).json({ error: 'Client not found' });
  try {
    const settings = await loadClientReportSettings(id);
    if (!settings) return res.status(404).json({ error: 'Client not found' });
    res.json(settings);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/report-settings/:clientId', authMiddleware, requireAdmin, async (req, res) => {
  const id = parseReportId(req.params.clientId);
  if (!id) return res.status(404).json({ error: 'Client not found' });
  const { enabled, include_users, excluded_user_ids, extra_recipients, expiry_alerts } = req.body || {};
  if (typeof enabled !== 'boolean' || typeof include_users !== 'boolean') return res.status(400).json({ error: 'enabled and include_users must be true or false.' });
  if (expiry_alerts != null && typeof expiry_alerts !== 'boolean') return res.status(400).json({ error: 'expiry_alerts must be true or false.' });
  if (excluded_user_ids != null && (!Array.isArray(excluded_user_ids) || excluded_user_ids.some(u => !parseReportId(u)))) {
    return res.status(400).json({ error: 'excluded_user_ids must be a list of user ids.' });
  }
  const v = validateReportEmails(extra_recipients);
  if (v.error) return res.status(400).json({ error: v.error });
  try {
    const client = await pool.query('SELECT name FROM clients WHERE id=$1', [id]);
    if (!client.rows[0]) return res.status(404).json({ error: 'Client not found' });
    const excluded = [...new Set((excluded_user_ids || []).map(Number))];
    await pool.query(
      `INSERT INTO client_report_settings (client_id, enabled, include_users, excluded_user_ids, extra_recipients, expiry_alerts, updated_at)
       VALUES ($1, $2, $3, $4, $5, COALESCE($6, TRUE), CURRENT_TIMESTAMP)
       ON CONFLICT (client_id) DO UPDATE SET enabled = $2, include_users = $3, excluded_user_ids = $4, extra_recipients = $5,
         expiry_alerts = COALESCE($6, client_report_settings.expiry_alerts), updated_at = CURRENT_TIMESTAMP`,
      [id, enabled, include_users, excluded, v.emails, typeof expiry_alerts === 'boolean' ? expiry_alerts : null]
    );
    const settings = await loadClientReportSettings(id);
    await logActivity(id, req.user.username, 'Report', `Monthly report recipients for ${client.rows[0].name} updated: ` +
      (enabled ? `${settings.recipients.length} recipient${settings.recipients.length === 1 ? '' : 's'}` : 'reports turned off'));
    res.json(settings);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// Client logins: their own client's reports that reached at least one
// recipient. No delivery details or addresses.
const MY_REPORTS_SQL = `SELECT r.id, to_char(r.period_start, 'YYYY-MM-DD') AS period_start, to_char(r.period_end, 'YYYY-MM-DD') AS period_end,
    r.kind, r.subject, r.created_at%s
  FROM reports r
  WHERE r.kind IN ('client', 'expiry') AND r.client_id = $1
    AND EXISTS (SELECT 1 FROM report_deliveries d WHERE d.report_id = r.id AND d.status = 'sent')`;

app.get('/api/my-reports', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Not authorized' });
  try {
    const result = await pool.query(MY_REPORTS_SQL.replace('%s', '') + ' ORDER BY r.period_start DESC, r.created_at DESC', [req.user.client_id]);
    res.json(result.rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.get('/api/my-reports/:id', authMiddleware, async (req, res) => {
  if (!isClientAccount(req)) return res.status(403).json({ error: 'Not authorized' });
  const id = parseReportId(req.params.id);
  if (!id) return res.status(404).json({ error: 'Report not found' });
  try {
    const result = await pool.query(MY_REPORTS_SQL.replace('%s', ', r.html') + ' AND r.id = $2', [req.user.client_id, id]);
    if (!result.rows[0]) return res.status(404).json({ error: 'Report not found' });
    // FEAT-014
    await logActivity(req.user.client_id, req.user.email, 'Download', `Opened the report "${String(result.rows[0].subject || 'Monthly report').slice(0, 200)}"`);
    res.json(result.rows[0]);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ============================================================
// SERVE HTML
// ============================================================

app.get('/', (req, res) => { res.sendFile(path.join(__dirname, 'index.html')); });
// Once mobile.e-techsystemsja.com is live, set MOBILE_APP_URL to it and /mobile
// goes there. The page moves the phone on rather than a plain redirect, because
// changes saved offline belong to this address: a phone that still has some
// opens the app here (?stay) until they've synced.
app.get('/mobile', (req, res) => {
  const target = String(process.env.MOBILE_APP_URL || '').trim().replace(/\/+$/, '');
  if (!/^https:\/\/[a-z0-9.-]+$/i.test(target) || req.query.stay !== undefined || req.query.code) return res.sendFile(path.join(__dirname, 'field-app.html'));
  res.set('Cache-Control', 'no-store').type('html').send(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>CAMS Field has moved</title></head>
<body><p>CAMS Field has moved to <a href="${target}/">${target}</a>.</p>
<script>var n=0;try{n=JSON.parse(localStorage.getItem('fieldapp_sync_queue')||'[]').length;}catch(e){}location.replace(n&&localStorage.getItem('token')?'/mobile?stay=1':'${target}/');</script></body></html>`);
});
app.get('*', (req, res) => { res.sendFile(path.join(__dirname, 'index.html')); });

// ============================================================
// START
// ============================================================

app.listen(port, () => {
  console.log(`🚀 Running on port ${port}`);
  console.log(`📊 DB: ${dbConnected ? '✅ Connected' : '❌ Disconnected'}`);
});
