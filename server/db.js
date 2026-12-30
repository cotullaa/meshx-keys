// Production SQLite (WAL mode) persistence layer for MeshX Keys
// Uses Node.js built-in node:sqlite (zero external dependencies).

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

function hashKey(raw) {
  return crypto.createHash('sha256').update(String(raw)).digest('hex');
}

function openDatabase({ dbPath, isProduction }) {
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const sqlite = new DatabaseSync(dbPath);

  sqlite.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS apis (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      slug TEXT NOT NULL,
      description TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS keys (
      id TEXT PRIMARY KEY,
      api_id TEXT NOT NULL,
      name TEXT NOT NULL,
      owner_id TEXT NOT NULL,
      prefix TEXT NOT NULL,
      preview TEXT NOT NULL,
      key_hash TEXT NOT NULL UNIQUE,
      plan TEXT NOT NULL,
      price_inr REAL NOT NULL DEFAULT 0,
      remaining INTEGER,
      total_credits INTEGER,
      rate_limit INTEGER NOT NULL DEFAULT 60,
      window_sec INTEGER NOT NULL DEFAULT 60,
      expires_at TEXT,
      enabled INTEGER NOT NULL DEFAULT 1,
      verifications INTEGER NOT NULL DEFAULT 0,
      last_used_at TEXT,
      meta_json TEXT NOT NULL DEFAULT '{}',
      created_at TEXT NOT NULL,
      FOREIGN KEY (api_id) REFERENCES apis(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS logs (
      id TEXT PRIMARY KEY,
      ts TEXT NOT NULL,
      key_id TEXT,
      key_name TEXT NOT NULL,
      api_id TEXT,
      valid INTEGER NOT NULL,
      code TEXT NOT NULL,
      latency_ms REAL NOT NULL,
      cost INTEGER NOT NULL DEFAULT 0,
      ip TEXT
    );

    CREATE TABLE IF NOT EXISTS rate_hits (
      key_id TEXT NOT NULL,
      ts INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_rate_hits_key_ts ON rate_hits(key_id, ts);

    CREATE TABLE IF NOT EXISTS ip_hits (
      ip TEXT NOT NULL,
      bucket TEXT NOT NULL,
      ts INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_ip_hits_lookup ON ip_hits(ip, bucket, ts);

    CREATE TABLE IF NOT EXISTS admin_sessions (
      token_hash TEXT PRIMARY KEY,
      created_at INTEGER NOT NULL,
      expires_at INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS razorpay_orders (
      order_id TEXT PRIMARY KEY,
      plan_id TEXT NOT NULL,
      api_id TEXT,
      buyer TEXT NOT NULL,
      amount_paise INTEGER NOT NULL,
      currency TEXT NOT NULL DEFAULT 'INR',
      status TEXT NOT NULL DEFAULT 'created',
      payment_id TEXT UNIQUE,
      issued_key_id TEXT,
      created_at TEXT NOT NULL,
      paid_at TEXT
    );
  `);

  // Seed default namespaces & optional demo key (NEVER seed demo key in production!)
  const apiCount = sqlite.prepare('SELECT COUNT(*) AS c FROM apis').get().c;
  if (apiCount === 0) {
    const now = new Date().toISOString();
    const insApi = sqlite.prepare('INSERT INTO apis (id, name, slug, description, created_at) VALUES (?, ?, ?, ?, ?)');
    insApi.run('api_prod_main', 'Primary Production API', 'primary-prod', 'Default API namespace for your paid endpoints & webhooks.', now);
    insApi.run('api_ai_gateway', 'AI Inference Gateway', 'ai-gateway', 'Rate-limited LLM & embedding endpoints with prepaid credits.', now);
  }

  if (!isProduction) {
    const demoRaw = 'mx_live_demo_99rs_try_me_in_playground';
    const existing = sqlite.prepare('SELECT id FROM keys WHERE key_hash = ?').get(hashKey(demoRaw));
    if (!existing) {
      const now = new Date().toISOString();
      const exp = new Date(Date.now() + 90 * 86400_000).toISOString();
      sqlite.prepare(`
        INSERT INTO keys (
          id, api_id, name, owner_id, prefix, preview, key_hash, plan, price_inr,
          remaining, total_credits, rate_limit, window_sec, expires_at, enabled,
          verifications, last_used_at, meta_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).run(
        'key_demo01',
        'api_prod_main',
        'Demo ₹99 Starter Key',
        'user_rahul',
        'mx_live',
        `${demoRaw.slice(0, 12)}••••${demoRaw.slice(-4)}`,
        hashKey(demoRaw),
        '₹99 Starter',
        99,
        1000,
        1000,
        60,
        60,
        exp,
        1,
        0,
        null,
        JSON.stringify({ tier: 'starter' }),
        now
      );
    }
  }

  return sqlite;
}

module.exports = { openDatabase, hashKey };
