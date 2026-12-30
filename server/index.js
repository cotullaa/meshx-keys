// MeshX Keys — Production-Hardened API Key, Rate Limiting & Prepaid Credit Engine
// Zero external dependencies (uses Node.js built-in node:sqlite in WAL mode).

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { URL } = require('node:url');
const { openDatabase, hashKey } = require('./db');

const ROOT_DIR = path.resolve(__dirname, '..');

// Minimal .env loader (does not override real environment variables)
function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (!(key in process.env)) process.env[key] = val;
  }
}

loadEnvFile(path.join(ROOT_DIR, '.env'));
loadEnvFile(path.join(ROOT_DIR, '.env.local'));

const NODE_ENV = process.env.NODE_ENV || 'development';
const IS_PROD = NODE_ENV === 'production';
const PORT = Number(process.env.PORT || 4500);
const DB_PATH = process.env.MESHX_DB_PATH
  ? path.resolve(process.env.MESHX_DB_PATH)
  : path.join(ROOT_DIR, 'data', 'meshx-keys.sqlite');

// Ensure admin credentials exist (in dev, auto-generate and save to .env.local so restarts keep them)
let ADMIN_PASSWORD = process.env.MESHX_ADMIN_PASSWORD || '';
let MASTER_KEY = process.env.MESHX_MASTER_KEY || '';

if (!ADMIN_PASSWORD || !MASTER_KEY) {
  if (IS_PROD) {
    throw new Error('MESHX_ADMIN_PASSWORD and MESHX_MASTER_KEY must be set when NODE_ENV=production');
  }
  ADMIN_PASSWORD = ADMIN_PASSWORD || `mx-admin-${crypto.randomBytes(6).toString('hex')}`;
  MASTER_KEY = MASTER_KEY || `mx_master_${crypto.randomBytes(16).toString('hex')}`;
  const envLocalPath = path.join(ROOT_DIR, '.env.local');
  fs.writeFileSync(
    envLocalPath,
    `# Auto-generated local credentials (DO NOT COMMIT)\nMESHX_ADMIN_PASSWORD=${ADMIN_PASSWORD}\nMESHX_MASTER_KEY=${MASTER_KEY}\n`,
    { encoding: 'utf8', mode: 0o600 }
  );
}

const ALLOWED_ORIGINS = new Set(
  String(process.env.MESHX_ALLOWED_ORIGINS || `http://localhost:${PORT},http://127.0.0.1:${PORT}`)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
);

const RAZORPAY_KEY_ID = process.env.RAZORPAY_KEY_ID || '';
const RAZORPAY_KEY_SECRET = process.env.RAZORPAY_KEY_SECRET || '';
const RAZORPAY_WEBHOOK_SECRET = process.env.RAZORPAY_WEBHOOK_SECRET || '';
const RAZORPAY_ENABLED = Boolean(RAZORPAY_KEY_ID && RAZORPAY_KEY_SECRET);

const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const SESSION_COOKIE = 'meshx_session';
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml'
};

const PLANS = [
  { id: 'starter99', name: '₹99 Starter', priceInr: 99, credits: 1000, rateLimitPerMin: 60 },
  { id: 'builder299', name: '₹299 Builder', priceInr: 299, credits: 5000, rateLimitPerMin: 180 },
  { id: 'startup999', name: '₹999 Startup', priceInr: 999, credits: 25000, rateLimitPerMin: 600 }
];

const sqlite = openDatabase({ dbPath: DB_PATH, isProduction: IS_PROD });
const sseClients = new Set();

function logJson(level, event, meta = {}) {
  console.log(JSON.stringify({ ts: new Date().toISOString(), level, event, ...meta }));
}

function broadcast(event, data) {
  const chunk = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try { res.write(chunk); } catch { sseClients.delete(res); }
  }
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  return req.socket.remoteAddress || '127.0.0.1';
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const pair of header.split(';')) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    const v = pair.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function securityHeaders(req, { isPublicApi = false } = {}) {
  const headers = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(self "https://checkout.razorpay.com" "https://api.razorpay.com")',
    'Content-Security-Policy': "default-src 'self'; script-src 'self' https://checkout.razorpay.com; style-src 'self' 'unsafe-inline' https://checkout.razorpay.com; img-src 'self' data: https://*.razorpay.com; connect-src 'self' https://api.razorpay.com https://lumberjack.razorpay.com; frame-src https://api.razorpay.com https://checkout.razorpay.com; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
  };
  if (IS_PROD) {
    headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
  }
  const origin = req.headers.origin;
  if (isPublicApi) {
    headers['Access-Control-Allow-Origin'] = origin || '*';
    headers['Cross-Origin-Resource-Policy'] = 'cross-origin';
  } else {
    headers['Cross-Origin-Opener-Policy'] = 'same-origin';
    headers['Cross-Origin-Resource-Policy'] = 'same-origin';
    if (origin && ALLOWED_ORIGINS.has(origin)) {
      headers['Access-Control-Allow-Origin'] = origin;
      headers['Access-Control-Allow-Credentials'] = 'true';
      headers['Vary'] = 'Origin';
    }
  }
  headers['Access-Control-Allow-Headers'] = 'Content-Type, Authorization';
  headers['Access-Control-Allow-Methods'] = 'GET, POST, PATCH, DELETE, OPTIONS';
  return headers;
}

function sendJson(req, res, status, data, opts = {}) {
  const body = JSON.stringify(data);
  const extra = opts.headers || {};
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
    ...securityHeaders(req, opts),
    ...extra
  });
  res.end(body);
}

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > 262_144) { reject(new Error('Payload too large (max 256 KB)')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const raw = await readRawBody(req);
  if (!raw.length) return {};
  try { return JSON.parse(raw.toString('utf8')); }
  catch { throw new Error('Invalid JSON body'); }
}

function hmacSha256Hex(secret, payload) {
  return crypto.createHmac('sha256', secret).update(payload).digest('hex');
}

function fulfillRazorpayOrder({ orderId, paymentId, planId, buyer, apiId }) {
  const plan = PLANS.find((p) => p.id === planId) || PLANS[0];
  sqlite.exec('BEGIN IMMEDIATE');
  try {
    const existingPay = sqlite.prepare('SELECT order_id, issued_key_id FROM razorpay_orders WHERE payment_id = ?').get(paymentId);
    if (existingPay) {
      sqlite.exec('COMMIT');
      return { duplicate: true, orderId: existingPay.order_id, issuedKeyId: existingPay.issued_key_id };
    }
    const nowIso = new Date().toISOString();
    const { rec, rawKey } = createKeyRecord({
      apiId,
      name: `${plan.name} — ${buyer || 'Razorpay Buyer'}`,
      ownerId: `rzp_${paymentId.slice(-8)}`,
      prefix: 'mx_live',
      remaining: plan.credits,
      rateLimit: { limit: plan.rateLimitPerMin, windowSec: 60 },
      expiresInDays: 365,
      plan: plan.name,
      priceInr: plan.priceInr,
      meta: { source: 'razorpay', orderId, paymentId }
    });
    const upd = sqlite.prepare(`
      UPDATE razorpay_orders SET status = 'paid', payment_id = ?, issued_key_id = ?, paid_at = ?
      WHERE order_id = ?
    `).run(paymentId, rec.id, nowIso, orderId);
    if (upd.changes === 0) {
      sqlite.prepare(`
        INSERT INTO razorpay_orders (order_id, plan_id, api_id, buyer, amount_paise, currency, status, payment_id, issued_key_id, created_at, paid_at)
        VALUES (?, ?, ?, ?, ?, 'INR', 'paid', ?, ?, ?, ?)
      `).run(orderId, plan.id, apiId || null, buyer || 'Razorpay Buyer', plan.priceInr * 100, paymentId, rec.id, nowIso, nowIso);
    }
    sqlite.exec('COMMIT');
    logJson('info', 'razorpay.fulfilled', { orderId, paymentId, keyId: rec.id, plan: plan.id });
    return { duplicate: false, keyId: rec.id, rawKey, details: rec, plan };
  } catch (err) {
    sqlite.exec('ROLLBACK');
    throw err;
  }
}

function checkIpLimit(ip, bucket, limit, windowSec = 60) {
  const now = Date.now();
  const cutoff = now - windowSec * 1000;
  sqlite.prepare('DELETE FROM ip_hits WHERE ip = ? AND bucket = ? AND ts <= ?').run(ip, bucket, cutoff);
  const count = sqlite.prepare('SELECT COUNT(*) AS c FROM ip_hits WHERE ip = ? AND bucket = ? AND ts > ?').get(ip, bucket, cutoff).c;
  if (count >= limit) return false;
  sqlite.prepare('INSERT INTO ip_hits (ip, bucket, ts) VALUES (?, ?, ?)').run(ip, bucket, now);
  return true;
}

function isAdminAuthenticated(req) {
  // 1. Server-to-server Master Key (Authorization: Bearer <MESHX_MASTER_KEY>)
  const auth = String(req.headers.authorization || '');
  if (auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    if (safeEqual(token, MASTER_KEY)) return true;
  }
  // 2. HttpOnly Admin Session Cookie
  const cookies = parseCookies(req);
  const rawToken = cookies[SESSION_COOKIE];
  if (!rawToken) return false;
  const tokenHash = hashKey(rawToken);
  const row = sqlite.prepare('SELECT expires_at FROM admin_sessions WHERE token_hash = ?').get(tokenHash);
  if (!row) return false;
  if (row.expires_at <= Date.now()) {
    sqlite.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').run(tokenHash);
    return false;
  }
  return true;
}

function rowToKey(r) {
  const expired = r.expires_at ? new Date(r.expires_at).getTime() <= Date.now() : false;
  let status = 'active';
  if (!r.enabled) status = 'revoked';
  else if (expired) status = 'expired';
  else if (r.remaining !== null && r.remaining <= 0) status = 'exhausted';
  return {
    id: r.id,
    apiId: r.api_id,
    name: r.name,
    ownerId: r.owner_id,
    prefix: r.prefix,
    preview: r.preview,
    plan: r.plan,
    priceInr: r.price_inr,
    remaining: r.remaining,
    totalCredits: r.total_credits,
    rateLimit: { limit: r.rate_limit, windowSec: r.window_sec },
    expiresAt: r.expires_at,
    enabled: Boolean(r.enabled),
    status,
    verifications: r.verifications,
    lastUsedAt: r.last_used_at,
    meta: JSON.parse(r.meta_json || '{}'),
    createdAt: r.created_at
  };
}

function generateRawKey(prefix = 'mx_live') {
  const clean = String(prefix || 'mx_live').replace(/[^a-zA-Z0-9_]/g, '').slice(0, 16) || 'mx_live';
  return `${clean}_${crypto.randomBytes(18).toString('base64url')}`;
}

function recordLog({ keyId, keyName, apiId, valid, code, latencyMs, cost, ip }) {
  const id = `log_${crypto.randomBytes(4).toString('hex')}`;
  const ts = new Date().toISOString();
  sqlite.prepare(`
    INSERT INTO logs (id, ts, key_id, key_name, api_id, valid, code, latency_ms, cost, ip)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(id, ts, keyId || null, keyName || 'Unknown', apiId || null, valid ? 1 : 0, code, latencyMs, cost || 0, ip || null);
  // Keep latest 5000 logs bounded
  sqlite.exec('DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY ts DESC LIMIT 5000)');
  broadcast('state_changed', { reason: 'verify' });
}

function verifyRawKey({ rawKey, apiId = null, cost = 1, ip = '127.0.0.1' }) {
  const started = process.hrtime.bigint();
  const ms = () => Number((Number(process.hrtime.bigint() - started) / 1e6).toFixed(2));

  if (!rawKey) return { httpStatus: 400, payload: { valid: false, code: 'MISSING_KEY', error: 'key is required' } };

  const h = hashKey(rawKey);
  sqlite.exec('BEGIN IMMEDIATE');
  try {
    const rec = sqlite.prepare('SELECT * FROM keys WHERE key_hash = ?').get(h);
    if (!rec) {
      sqlite.exec('COMMIT');
      const latencyMs = ms();
      recordLog({ valid: false, code: 'NOT_FOUND', latencyMs, cost: 0, ip });
      return { httpStatus: 200, payload: { valid: false, code: 'NOT_FOUND', latencyMs } };
    }
    if (apiId && rec.api_id !== apiId) {
      sqlite.exec('COMMIT');
      const latencyMs = ms();
      recordLog({ keyId: rec.id, keyName: rec.name, apiId: rec.api_id, valid: false, code: 'WRONG_API', latencyMs, cost: 0, ip });
      return { httpStatus: 200, payload: { valid: false, keyId: rec.id, code: 'WRONG_API', latencyMs } };
    }
    if (!rec.enabled) {
      sqlite.exec('COMMIT');
      const latencyMs = ms();
      recordLog({ keyId: rec.id, keyName: rec.name, apiId: rec.api_id, valid: false, code: 'REVOKED', latencyMs, cost: 0, ip });
      return { httpStatus: 200, payload: { valid: false, keyId: rec.id, code: 'REVOKED', latencyMs } };
    }
    if (rec.expires_at && new Date(rec.expires_at).getTime() <= Date.now()) {
      sqlite.exec('COMMIT');
      const latencyMs = ms();
      recordLog({ keyId: rec.id, keyName: rec.name, apiId: rec.api_id, valid: false, code: 'EXPIRED', latencyMs, cost: 0, ip });
      return { httpStatus: 200, payload: { valid: false, keyId: rec.id, code: 'EXPIRED', latencyMs } };
    }

    // Persistent SQLite sliding-window rate limit
    const now = Date.now();
    const cutoff = now - rec.window_sec * 1000;
    sqlite.prepare('DELETE FROM rate_hits WHERE key_id = ? AND ts <= ?').run(rec.id, cutoff);
    const hits = sqlite.prepare('SELECT COUNT(*) AS c, MIN(ts) AS oldest FROM rate_hits WHERE key_id = ? AND ts > ?').get(rec.id, cutoff);
    if (hits.c >= rec.rate_limit) {
      sqlite.exec('COMMIT');
      const latencyMs = ms();
      recordLog({ keyId: rec.id, keyName: rec.name, apiId: rec.api_id, valid: false, code: 'RATE_LIMITED', latencyMs, cost: 0, ip });
      return {
        httpStatus: 200,
        payload: {
          valid: false,
          keyId: rec.id,
          code: 'RATE_LIMITED',
          rateLimit: { limit: rec.rate_limit, remaining: 0, reset: (hits.oldest || now) + rec.window_sec * 1000 },
          latencyMs
        }
      };
    }

    if (rec.remaining !== null && rec.remaining < cost) {
      sqlite.exec('COMMIT');
      const latencyMs = ms();
      recordLog({ keyId: rec.id, keyName: rec.name, apiId: rec.api_id, valid: false, code: 'INSUFFICIENT_CREDITS', latencyMs, cost: 0, ip });
      return {
        httpStatus: 200,
        payload: { valid: false, keyId: rec.id, code: 'INSUFFICIENT_CREDITS', remaining: rec.remaining, latencyMs }
      };
    }

    const newRemaining = rec.remaining !== null ? Math.max(0, rec.remaining - cost) : null;
    const nowIso = new Date().toISOString();
    sqlite.prepare('INSERT INTO rate_hits (key_id, ts) VALUES (?, ?)').run(rec.id, now);
    sqlite.prepare('UPDATE keys SET remaining = ?, verifications = verifications + 1, last_used_at = ? WHERE id = ?').run(newRemaining, nowIso, rec.id);
    sqlite.exec('COMMIT');

    const latencyMs = ms();
    recordLog({ keyId: rec.id, keyName: rec.name, apiId: rec.api_id, valid: true, code: 'VALID', latencyMs, cost, ip });

    return {
      httpStatus: 200,
      payload: {
        valid: true,
        code: 'VALID',
        keyId: rec.id,
        apiId: rec.api_id,
        ownerId: rec.owner_id,
        remaining: newRemaining,
        rateLimit: {
          limit: rec.rate_limit,
          remaining: Math.max(0, rec.rate_limit - (hits.c + 1)),
          reset: (hits.oldest || now) + rec.window_sec * 1000
        },
        expiresAt: rec.expires_at,
        meta: JSON.parse(rec.meta_json || '{}'),
        latencyMs
      }
    };
  } catch (err) {
    sqlite.exec('ROLLBACK');
    throw err;
  }
}

function createKeyRecord({ apiId, name, ownerId, prefix, remaining, rateLimit, expiresInDays, meta, plan, priceInr }) {
  const targetApi = sqlite.prepare('SELECT id FROM apis WHERE id = ?').get(apiId) || sqlite.prepare('SELECT id FROM apis ORDER BY created_at ASC LIMIT 1').get();
  if (!targetApi) throw new Error('No API namespace exists');
  const rawKey = generateRawKey(prefix || 'mx_live');
  const rem = remaining === null || remaining === undefined ? 1000 : Math.max(0, Math.round(Number(remaining)));
  const rec = {
    id: `key_${crypto.randomBytes(4).toString('hex')}`,
    api_id: targetApi.id,
    name: String(name || 'API Key').trim().slice(0, 60),
    owner_id: String(ownerId || 'anonymous').trim().slice(0, 60),
    prefix: rawKey.split('_').slice(0, 2).join('_'),
    preview: `${rawKey.slice(0, 12)}••••${rawKey.slice(-4)}`,
    key_hash: hashKey(rawKey),
    plan: String(plan || 'Custom'),
    price_inr: Number(priceInr || 0),
    remaining: rem,
    total_credits: rem,
    rate_limit: Math.max(1, Math.round(Number(rateLimit?.limit || 60))),
    window_sec: Math.max(1, Math.round(Number(rateLimit?.windowSec || 60))),
    expires_at: expiresInDays ? new Date(Date.now() + Number(expiresInDays) * 86400_000).toISOString() : null,
    enabled: 1,
    verifications: 0,
    last_used_at: null,
    meta_json: JSON.stringify(meta && typeof meta === 'object' ? meta : {}),
    created_at: new Date().toISOString()
  };

  sqlite.prepare(`
    INSERT INTO keys (
      id, api_id, name, owner_id, prefix, preview, key_hash, plan, price_inr,
      remaining, total_credits, rate_limit, window_sec, expires_at, enabled,
      verifications, last_used_at, meta_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    rec.id, rec.api_id, rec.name, rec.owner_id, rec.prefix, rec.preview, rec.key_hash,
    rec.plan, rec.price_inr, rec.remaining, rec.total_credits, rec.rate_limit, rec.window_sec,
    rec.expires_at, rec.enabled, rec.verifications, rec.last_used_at, rec.meta_json, rec.created_at
  );
  broadcast('state_changed', { reason: 'key_created' });
  return { rec: rowToKey(rec), rawKey };
}

function serveStatic(req, res, pathname) {
  let rel = pathname === '/' ? '/index.html' : pathname;
  rel = path.normalize(rel).replace(/^(\.\.(\/|\\|$))+/, '');
  const fullPath = path.join(PUBLIC_DIR, rel);
  if (!fullPath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403, securityHeaders(req));
    return res.end('Forbidden');
  }
  fs.readFile(fullPath, (err, content) => {
    if (err) return sendJson(req, res, 404, { error: 'Not found' });
    const ext = path.extname(fullPath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Cache-Control': ext === '.html' ? 'no-cache' : 'public, max-age=300',
      ...securityHeaders(req)
    });
    res.end(content);
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = urlObj.pathname;
    const method = req.method || 'GET';
    const ip = getClientIp(req);

    if (method === 'OPTIONS') {
      const isPub = pathname === '/v1/keys/verify' || pathname === '/api/demo/verify';
      res.writeHead(204, securityHeaders(req, { isPublicApi: isPub }));
      return res.end();
    }

    // Public Health
    if (method === 'GET' && pathname === '/api/health') {
      return sendJson(req, res, 200, {
        status: 'ok',
        service: 'meshx-keys',
        version: '2.0.0',
        storage: 'sqlite-wal',
        env: NODE_ENV
      }, { isPublicApi: true });
    }

    // Auth endpoints
    if (method === 'GET' && pathname === '/api/auth/status') {
      return sendJson(req, res, 200, {
        authenticated: isAdminAuthenticated(req),
        env: NODE_ENV,
        demoEnabled: !IS_PROD
      });
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      if (!checkIpLimit(ip, 'login', 10, 60)) {
        return sendJson(req, res, 429, { error: 'Too many login attempts. Wait 60s.' });
      }
      const body = await readJson(req);
      if (!safeEqual(body.password || '', ADMIN_PASSWORD)) {
        logJson('warn', 'auth.login_failed', { ip });
        return sendJson(req, res, 401, { error: 'Invalid admin password' });
      }
      const token = crypto.randomBytes(24).toString('base64url');
      const now = Date.now();
      sqlite.prepare('INSERT INTO admin_sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)').run(hashKey(token), now, now + SESSION_TTL_MS);
      const cookieFlags = `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${IS_PROD ? '; Secure' : ''}`;
      logJson('info', 'auth.login_ok', { ip });
      return sendJson(req, res, 200, { authenticated: true }, { headers: { 'Set-Cookie': cookieFlags } });
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      const token = parseCookies(req)[SESSION_COOKIE];
      if (token) sqlite.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').run(hashKey(token));
      const clear = `${SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
      return sendJson(req, res, 200, { authenticated: false }, { headers: { 'Set-Cookie': clear } });
    }

    // Public Verify Endpoint (IP rate-limited to stop brute force)
    if (method === 'POST' && pathname === '/v1/keys/verify') {
      if (!checkIpLimit(ip, 'verify', 120, 60)) {
        return sendJson(req, res, 429, { valid: false, code: 'IP_RATE_LIMITED', error: 'Too many requests from this IP' }, { isPublicApi: true });
      }
      const body = await readJson(req);
      const out = verifyRawKey({
        rawKey: String(body.key || '').trim(),
        apiId: body.apiId || null,
        cost: Math.max(0, Number(body.cost !== undefined ? body.cost : 1)),
        ip
      });
      return sendJson(req, res, out.httpStatus, out.payload, { isPublicApi: true });
    }

    // Razorpay Public Config (never exposes secret key!)
    if (method === 'GET' && pathname === '/api/payments/config') {
      return sendJson(req, res, 200, {
        enabled: RAZORPAY_ENABLED,
        keyId: RAZORPAY_ENABLED ? RAZORPAY_KEY_ID : null,
        webhookConfigured: Boolean(RAZORPAY_WEBHOOK_SECRET),
        currency: 'INR',
        plans: PLANS
      });
    }

    // Create Real Razorpay Order (POST https://api.razorpay.com/v1/orders)
    if (method === 'POST' && pathname === '/api/payments/order') {
      if (!checkIpLimit(ip, 'pay_order', 20, 60)) {
        return sendJson(req, res, 429, { error: 'Too many checkout requests' });
      }
      if (!RAZORPAY_ENABLED) {
        return sendJson(req, res, 503, { error: 'Razorpay keys not configured. Set RAZORPAY_KEY_ID and RAZORPAY_KEY_SECRET in .env.local or env vars.' });
      }
      const body = await readJson(req);
      const plan = PLANS.find((p) => p.id === body.planId) || PLANS[0];
      const buyer = String(body.buyer || 'UPI Buyer').trim().slice(0, 60);
      const amountPaise = plan.priceInr * 100;
      const authHeader = 'Basic ' + Buffer.from(`${RAZORPAY_KEY_ID}:${RAZORPAY_KEY_SECRET}`).toString('base64');

      const rzpRes = await fetch('https://api.razorpay.com/v1/orders', {
        method: 'POST',
        headers: { Authorization: authHeader, 'Content-Type': 'application/json' },
        body: JSON.stringify({
          amount: amountPaise,
          currency: 'INR',
          receipt: `mx_${Date.now()}`,
          notes: { planId: plan.id, buyer }
        })
      });
      const rzpOrder = await rzpRes.json().catch(() => ({}));
      if (!rzpRes.ok || !rzpOrder.id) {
        logJson('error', 'razorpay.order_failed', { status: rzpRes.status, error: rzpOrder.error?.description });
        return sendJson(req, res, 502, { error: rzpOrder.error?.description || 'Failed to create Razorpay order' });
      }

      sqlite.prepare(`
        INSERT INTO razorpay_orders (order_id, plan_id, api_id, buyer, amount_paise, currency, status, created_at)
        VALUES (?, ?, ?, ?, ?, 'INR', 'created', ?)
      `).run(rzpOrder.id, plan.id, body.apiId || null, buyer, amountPaise, new Date().toISOString());

      return sendJson(req, res, 201, {
        orderId: rzpOrder.id,
        amountPaise,
        currency: 'INR',
        keyId: RAZORPAY_KEY_ID,
        plan
      });
    }

    // Verify Razorpay Checkout Signature (HMAC-SHA256) & Issue Live API Key
    if (method === 'POST' && pathname === '/api/payments/verify') {
      if (!RAZORPAY_ENABLED) {
        return sendJson(req, res, 503, { error: 'Razorpay not configured' });
      }
      const body = await readJson(req);
      const orderId = String(body.razorpay_order_id || '');
      const paymentId = String(body.razorpay_payment_id || '');
      const signature = String(body.razorpay_signature || '');
      if (!orderId || !paymentId || !signature) {
        return sendJson(req, res, 400, { error: 'Missing Razorpay verification fields' });
      }
      const expected = hmacSha256Hex(RAZORPAY_KEY_SECRET, `${orderId}|${paymentId}`);
      if (!safeEqual(expected, signature)) {
        logJson('warn', 'razorpay.bad_signature', { orderId, paymentId, ip });
        return sendJson(req, res, 401, { error: 'Invalid Razorpay payment signature' });
      }
      const order = sqlite.prepare('SELECT * FROM razorpay_orders WHERE order_id = ?').get(orderId);
      if (!order) return sendJson(req, res, 404, { error: 'Order not found' });

      const out = fulfillRazorpayOrder({
        orderId,
        paymentId,
        planId: order.plan_id,
        buyer: order.buyer,
        apiId: order.api_id
      });
      if (out.duplicate) {
        return sendJson(req, res, 200, { paid: true, duplicate: true, keyId: out.issuedKeyId });
      }
      return sendJson(req, res, 201, { paid: true, keyId: out.keyId, key: out.rawKey, plan: out.plan, details: out.details });
    }

    // Real Razorpay Webhook (X-Razorpay-Signature HMAC-SHA256, idempotent)
    if (method === 'POST' && pathname === '/api/webhooks/razorpay') {
      if (!RAZORPAY_WEBHOOK_SECRET) {
        return sendJson(req, res, 503, { error: 'RAZORPAY_WEBHOOK_SECRET not configured' });
      }
      const rawBuf = await readRawBody(req);
      const sig = String(req.headers['x-razorpay-signature'] || '');
      const expected = hmacSha256Hex(RAZORPAY_WEBHOOK_SECRET, rawBuf);
      if (!sig || !safeEqual(expected, sig)) {
        logJson('warn', 'razorpay.webhook_bad_sig', { ip });
        return sendJson(req, res, 401, { error: 'Invalid webhook signature' });
      }
      const evt = JSON.parse(rawBuf.toString('utf8') || '{}');
      if (evt.event === 'payment.captured' || evt.event === 'order.paid') {
        const pay = evt.payload?.payment?.entity || {};
        const orderId = pay.order_id || evt.payload?.order?.entity?.id || `wh_${crypto.randomBytes(4).toString('hex')}`;
        const paymentId = pay.id || `pay_${crypto.randomBytes(4).toString('hex')}`;
        const storedOrder = sqlite.prepare('SELECT * FROM razorpay_orders WHERE order_id = ?').get(orderId);
        const planId = storedOrder?.plan_id || pay.notes?.planId || 'starter99';
        const buyer = storedOrder?.buyer || pay.email || pay.notes?.buyer || 'Razorpay Webhook';
        const out = fulfillRazorpayOrder({ orderId, paymentId, planId, buyer, apiId: storedOrder?.api_id || null });
        return sendJson(req, res, 200, { ok: true, event: evt.event, duplicate: out.duplicate, keyId: out.keyId || out.issuedKeyId });
      }
      return sendJson(req, res, 200, { ok: true, ignored: evt.event || 'unknown' });
    }

    // Homepage Demo Verify (only active outside production)
    if (method === 'POST' && pathname === '/api/demo/verify') {
      if (IS_PROD) return sendJson(req, res, 404, { error: 'Demo endpoint disabled in production' });
      if (!checkIpLimit(ip, 'demo', 20, 60)) return sendJson(req, res, 429, { error: 'Demo rate limit reached' });
      const out = verifyRawKey({ rawKey: 'mx_live_demo_99rs_try_me_in_playground', cost: 1, ip });
      return sendJson(req, res, out.httpStatus, out.payload);
    }

    // ============================================================
    // PROTECTED ADMIN ROUTES (Require Session Cookie or MASTER_KEY)
    // ============================================================
    const isProtected =
      pathname === '/api/state' ||
      pathname === '/api/events' ||
      pathname === '/api/apis' ||
      pathname === '/api/checkout/razorpay-sim' ||
      pathname.startsWith('/v1/keys/');

    if (isProtected && !isAdminAuthenticated(req)) {
      return sendJson(req, res, 401, { error: 'Authentication required (admin session or Bearer MESHX_MASTER_KEY)' });
    }

    if (method === 'GET' && pathname === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
        ...securityHeaders(req)
      });
      res.write(`event: hello\ndata: ${JSON.stringify({ ok: true })}\n\n`);
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    if (method === 'GET' && pathname === '/api/state') {
      const apis = sqlite.prepare('SELECT id, name, slug, description, created_at AS createdAt FROM apis ORDER BY created_at ASC').all();
      const keyRows = sqlite.prepare('SELECT * FROM keys ORDER BY created_at DESC').all();
      const keys = keyRows.map(rowToKey);
      const logs = sqlite.prepare('SELECT id, ts, key_id AS keyId, key_name AS keyName, api_id AS apiId, valid, code, latency_ms AS latencyMs, cost FROM logs ORDER BY ts DESC LIMIT 60').all()
        .map((l) => ({ ...l, valid: Boolean(l.valid) }));

      const statRow = sqlite.prepare(`
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN valid = 1 THEN 1 ELSE 0 END) AS validCount,
               SUM(CASE WHEN valid = 0 THEN 1 ELSE 0 END) AS blockedCount,
               AVG(latency_ms) AS avgLatency
        FROM logs
      `).get();
      const revRow = sqlite.prepare('SELECT COALESCE(SUM(price_inr), 0) AS rev FROM keys').get();

      return sendJson(req, res, 200, {
        apis,
        keys,
        logs,
        plans: PLANS,
        stats: {
          totalKeys: keys.length,
          activeKeys: keys.filter((k) => k.status === 'active').length,
          totalVerifications: statRow.total || 0,
          validCount: statRow.validCount || 0,
          blockedCount: statRow.blockedCount || 0,
          avgLatencyMs: Number((statRow.avgLatency || 0).toFixed(2)),
          revenueInr: revRow.rev || 0
        }
      });
    }

    if (method === 'POST' && pathname === '/api/apis') {
      const body = await readJson(req);
      const name = String(body.name || '').trim().slice(0, 60);
      if (!name) return sendJson(req, res, 400, { error: 'API name is required' });
      const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'api';
      const apiRec = {
        id: `api_${crypto.randomBytes(3).toString('hex')}`,
        name,
        slug,
        description: String(body.description || 'Managed API namespace').slice(0, 140),
        createdAt: new Date().toISOString()
      };
      sqlite.prepare('INSERT INTO apis (id, name, slug, description, created_at) VALUES (?, ?, ?, ?, ?)').run(
        apiRec.id, apiRec.name, apiRec.slug, apiRec.description, apiRec.createdAt
      );
      broadcast('state_changed', { reason: 'api_created' });
      return sendJson(req, res, 201, { api: apiRec });
    }

    if (method === 'POST' && pathname === '/v1/keys/create') {
      const body = await readJson(req);
      const { rec, rawKey } = createKeyRecord({
        apiId: body.apiId,
        name: body.name,
        ownerId: body.ownerId,
        prefix: body.prefix || 'mx_live',
        remaining: body.remaining,
        rateLimit: body.rateLimit,
        expiresInDays: body.expiresInDays,
        meta: body.meta,
        plan: body.plan || 'Custom',
        priceInr: body.priceInr || 0
      });
      return sendJson(req, res, 201, { keyId: rec.id, key: rawKey, details: rec });
    }

    if (method === 'POST' && pathname === '/v1/keys/update') {
      const body = await readJson(req);
      const rec = sqlite.prepare('SELECT * FROM keys WHERE id = ?').get(body.keyId);
      if (!rec) return sendJson(req, res, 404, { error: 'Key not found' });

      const enabled = typeof body.enabled === 'boolean' ? (body.enabled ? 1 : 0) : rec.enabled;
      const add = typeof body.addCredits === 'number' && body.addCredits > 0 ? Math.round(body.addCredits) : 0;
      const remaining = rec.remaining !== null ? rec.remaining + add : null;
      const totalCredits = rec.total_credits !== null ? rec.total_credits + add : null;
      const rateLimit = typeof body.rateLimitPerMin === 'number' && body.rateLimitPerMin > 0 ? Math.round(body.rateLimitPerMin) : rec.rate_limit;
      const name = typeof body.name === 'string' && body.name.trim() ? body.name.trim().slice(0, 60) : rec.name;

      sqlite.prepare('UPDATE keys SET enabled = ?, remaining = ?, total_credits = ?, rate_limit = ?, name = ? WHERE id = ?').run(
        enabled, remaining, totalCredits, rateLimit, name, rec.id
      );
      const updated = sqlite.prepare('SELECT * FROM keys WHERE id = ?').get(rec.id);
      broadcast('state_changed', { reason: 'key_updated' });
      return sendJson(req, res, 200, { key: rowToKey(updated) });
    }

    if (method === 'POST' && pathname === '/v1/keys/revoke') {
      const body = await readJson(req);
      const rec = sqlite.prepare('SELECT * FROM keys WHERE id = ?').get(body.keyId);
      if (!rec) return sendJson(req, res, 404, { error: 'Key not found' });
      sqlite.prepare('UPDATE keys SET enabled = 0 WHERE id = ?').run(rec.id);
      const updated = sqlite.prepare('SELECT * FROM keys WHERE id = ?').get(rec.id);
      broadcast('state_changed', { reason: 'key_revoked' });
      return sendJson(req, res, 200, { revoked: true, key: rowToKey(updated) });
    }

    // Razorpay checkout integration intentionally excluded per request.
    if (method === 'POST' && pathname === '/api/checkout/razorpay-sim') {
      if (IS_PROD) return sendJson(req, res, 501, { error: 'Wire Razorpay webhook here in production' });
      const body = await readJson(req);
      const plan = PLANS.find((p) => p.id === body.planId) || PLANS[0];
      const { rec, rawKey } = createKeyRecord({
        apiId: body.apiId,
        name: `${plan.name} — ${body.buyer || 'UPI Buyer'}`,
        ownerId: body.ownerId || `upi_${crypto.randomBytes(2).toString('hex')}`,
        prefix: 'mx_live',
        remaining: plan.credits,
        rateLimit: { limit: plan.rateLimitPerMin, windowSec: 60 },
        expiresInDays: 365,
        plan: plan.name,
        priceInr: plan.priceInr,
        meta: { source: 'upi_checkout_demo' }
      });
      return sendJson(req, res, 201, {
        paid: true,
        orderId: `order_${crypto.randomBytes(5).toString('hex')}`,
        plan,
        keyId: rec.id,
        key: rawKey,
        details: rec
      });
    }

    const delMatch = pathname.match(/^\/v1\/keys\/([A-Za-z0-9_]+)$/);
    if (method === 'DELETE' && delMatch) {
      const info = sqlite.prepare('DELETE FROM keys WHERE id = ?').run(delMatch[1]);
      if (info.changes === 0) return sendJson(req, res, 404, { error: 'Key not found' });
      sqlite.prepare('DELETE FROM rate_hits WHERE key_id = ?').run(delMatch[1]);
      broadcast('state_changed', { reason: 'key_deleted' });
      return sendJson(req, res, 200, { deleted: true });
    }

    if (pathname.startsWith('/api/') || pathname.startsWith('/v1/')) {
      return sendJson(req, res, 404, { error: 'Endpoint not found' });
    }

    return serveStatic(req, res, pathname);
  } catch (err) {
    logJson('error', 'http.error', { message: err.message });
    if (!res.headersSent) sendJson(req, res, 400, { error: err.message || 'Bad request' });
  }
});

// Slowloris / connection abuse timeouts
server.headersTimeout = 10_000;
server.requestTimeout = 15_000;
server.keepAliveTimeout = 5_000;
server.maxHeadersCount = 50;

// Periodic SQLite hygiene: prune expired sessions & old rate-limit buckets
function pruneStaleRows() {
  try {
    const now = Date.now();
    sqlite.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(now);
    sqlite.prepare('DELETE FROM rate_hits WHERE ts <= ?').run(now - 2 * 60 * 60 * 1000);
    sqlite.prepare('DELETE FROM ip_hits WHERE ts <= ?').run(now - 10 * 60 * 1000);
  } catch (err) {
    logJson('error', 'db.prune_failed', { message: err.message });
  }
}
const pruneTimer = setInterval(pruneStaleRows, 15 * 60 * 1000);
pruneTimer.unref();

function shutdown(signal) {
  logJson('info', 'server.shutdown', { signal });
  clearInterval(pruneTimer);
  server.close(() => {
    try { sqlite.close(); } catch {}
    process.exit(0);
  });
}

if (require.main === module) {
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('unhandledRejection', (reason) => {
    logJson('error', 'process.unhandled_rejection', { message: String(reason) });
  });
  process.on('uncaughtException', (err) => {
    logJson('error', 'process.uncaught_exception', { message: err.message });
    shutdown('uncaughtException');
  });

  server.listen(PORT, '127.0.0.1', () => {
    logJson('info', 'server.started', { port: PORT, env: NODE_ENV, dbPath: DB_PATH, storage: 'sqlite-wal' });
    console.log('');
    console.log('  ▲ MeshX Keys v2.0 (Production-Hardened · SQLite WAL · Auth Enabled)');
    console.log(`  ➜  Local UI:   http://localhost:${PORT}`);
    console.log(`  ➜  Verify API: http://localhost:${PORT}/v1/keys/verify`);
    if (!IS_PROD) {
      console.log(`  ➜  Dev Admin Password: saved in .env.local`);
    }
    console.log('');
  });
}

module.exports = { server, getMasterKey: () => MASTER_KEY, getAdminPassword: () => ADMIN_PASSWORD };
