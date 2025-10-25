/**
 * Simple key generation + persistent storage example.
 * - Issues HMAC-signed keys
 * - Persists issued keys in SQLite (id, key, payload, issued_at, expires_at, revoked)
 * - Admin endpoints protected by basic auth (set ADMIN_USER/ADMIN_PASS)
 *
 * Environment:
 * - HMAC_SECRET (required in production)
 * - ADMIN_USER, ADMIN_PASS (for admin endpoints)
 * - PORT (optional)
 *
 * Run:
 *   npm install
 *   HMAC_SECRET="longrandom" ADMIN_USER="admin" ADMIN_PASS="hunter2" npm start
 */
const express = require('express');
const bodyParser = require('body-parser');
const crypto = require('crypto');
const helmet = require('helmet');
const Database = require('better-sqlite3');
const basicAuth = require('express-basic-auth');
const { RateLimiterMemory } = require('rate-limit-flexible');

const app = express();
app.use(helmet());
app.use(bodyParser.json());
app.use(express.static('public'));

const HMAC_SECRET = process.env.HMAC_SECRET || 'change_this_to_a_strong_random_secret';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'password';

// Setup simple rate limiter for public endpoints
const rateLimiter = new RateLimiterMemory({
  points: 10, // 10 requests
  duration: 1, // per 1 second by IP
});

function rateLimitMiddleware(req, res, next) {
  const ip = req.ip || req.connection.remoteAddress;
  rateLimiter.consume(ip)
    .then(() => next())
    .catch(() => res.status(429).json({ success: false, message: 'Too many requests' }));
}

// Setup DB
const db = new Database('keys.db');
db.prepare(`
  CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE,
    payload TEXT,
    issued_at INTEGER,
    expires_at INTEGER,
    revoked INTEGER DEFAULT 0
  )
`).run();

// Utilities
function createSignedKey(payloadObj) {
  const payload = {
    iat: Math.floor(Date.now() / 1000),
    ...payloadObj
  };
  const payloadJson = JSON.stringify(payload);
  const payloadB64 = Buffer.from(payloadJson).toString('base64url');

  const hmac = crypto.createHmac('sha256', HMAC_SECRET);
  hmac.update(payloadB64);
  const sig = hmac.digest('base64url');

  const raw = `${payloadB64}.${sig}`;
  // compact into URL-safe base64 for easier transport, split into groups for readability
  const compact = Buffer.from(raw).toString('base64url');
  return compact.match(/.{1,4}/g).join('-');
}

function verifySignedKey(keyStr) {
  const compact = keyStr.replace(/-/g, '');
  try {
    const raw = Buffer.from(compact, 'base64url').toString();
    const [payloadB64, sig] = raw.split('.');
    if (!payloadB64 || !sig) return { valid: false, reason: 'malformed' };

    const hmac = crypto.createHmac('sha256', HMAC_SECRET);
    hmac.update(payloadB64);
    const expected = hmac.digest('base64url');

    // timing-safe comparison
    const ok = crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(sig));
    if (!ok) return { valid: false, reason: 'signature_mismatch' };

    const payloadJson = Buffer.from(payloadB64, 'base64url').toString();
    const payload = JSON.parse(payloadJson);
    if (payload.exp && Math.floor(Date.now() / 1000) > payload.exp) {
      return { valid: false, reason: 'expired', payload };
    }
    return { valid: true, reason: 'ok', payload };
  } catch (err) {
    return { valid: false, reason: 'parse_error', error: err.message };
  }
}

// Admin auth
app.use('/admin', basicAuth({
  users: { [ADMIN_USER]: ADMIN_PASS },
  challenge: true
}));

// Public endpoints
app.post('/api/generate', rateLimitMiddleware, (req, res) => {
  const { type = 'standard', days = 0, notes = '' } = req.body || {};
  const payload = { type, notes };
  if (Number(days) > 0) {
    payload.exp = Math.floor(Date.now() / 1000) + Number(days) * 24 * 60 * 60;
  }
  const key = createSignedKey(payload);
  const issued_at = Math.floor(Date.now() / 1000);
  const expires_at = payload.exp || null;

  // persist
  const stmt = db.prepare('INSERT INTO keys (key, payload, issued_at, expires_at) VALUES (?, ?, ?, ?)');
  stmt.run(key, JSON.stringify(payload), issued_at, expires_at);

  res.json({ success: true, key, payload });
});

app.post('/api/verify', rateLimitMiddleware, (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ success: false, message: 'key required' });

  const check = verifySignedKey(key);
  if (!check.valid) {
    return res.json({ success: false, reason: check.reason });
  }

  // Check DB: exists and not revoked
  const row = db.prepare('SELECT * FROM keys WHERE key = ?').get(key);
  if (!row) {
    return res.json({ success: false, reason: 'not_issued' });
  }
  if (row.revoked) {
    return res.json({ success: false, reason: 'revoked' });
  }
  // optionally check expiry in DB as well
  if (row.expires_at && row.expires_at < Math.floor(Date.now() / 1000)) {
    return res.json({ success: false, reason: 'expired' });
  }

  res.json({ success: true, reason: 'ok', payload: JSON.parse(row.payload) });
});

app.get('/api/health', (_, res) => res.json({ ok: true }));

// Admin endpoints
app.get('/admin/list', (req, res) => {
  const rows = db.prepare('SELECT id, key, payload, issued_at, expires_at, revoked FROM keys ORDER BY issued_at DESC').all();
  res.json({ success: true, keys: rows });
});

app.post('/admin/revoke', (req, res) => {
  const { key } = req.body || {};
  if (!key) return res.status(400).json({ success: false, message: 'key required' });

  const stmt = db.prepare('UPDATE keys SET revoked = 1 WHERE key = ?');
  const r = stmt.run(key);
  if (r.changes === 0) return res.json({ success: false, message: 'not_found' });
  res.json({ success: true, message: 'revoked' });
});

app.post('/admin/issue', (req, res) => {
  // Admin can issue with arbitrary payload
  const { type = 'standard', days = 0, notes = '' } = req.body || {};
  const payload = { type, notes };
  if (Number(days) > 0) payload.exp = Math.floor(Date.now() / 1000) + Number(days) * 24 * 60 * 60;

  const key = createSignedKey(payload);
  const issued_at = Math.floor(Date.now() / 1000);
  const expires_at = payload.exp || null;
  db.prepare('INSERT INTO keys (key, payload, issued_at, expires_at) VALUES (?, ?, ?, ?)').run(key, JSON.stringify(payload), issued_at, expires_at);
  res.json({ success: true, key, payload });
});

const port = process.env.PORT || 3000;
app.listen(port, () => {
  console.log(`Key generator server listening on http://localhost:${port}`);
});