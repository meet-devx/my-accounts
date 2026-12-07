CREATE TABLE IF NOT EXISTS upstreams (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL UNIQUE,
  url TEXT NOT NULL,
  auth_type TEXT NOT NULL DEFAULT 'oauth' CHECK (auth_type IN ('none', 'header', 'oauth')),
  header_name TEXT,
  secret_enc TEXT,
  oauth_meta_json TEXT,
  client_id TEXT,
  client_secret_enc TEXT,
  tool_access_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS connections (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  upstream_id INTEGER NOT NULL,
  account_label TEXT NOT NULL,
  access_token_enc TEXT NOT NULL,
  refresh_token_enc TEXT,
  expires_at INTEGER,
  scopes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (upstream_id, account_label)
);

CREATE TABLE IF NOT EXISTS oauth_pending (
  state TEXT PRIMARY KEY,
  upstream_id INTEGER NOT NULL,
  label TEXT NOT NULL,
  verifier TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  providers_json TEXT NOT NULL DEFAULT '["*"]',
  accounts_json TEXT NOT NULL DEFAULT '["*"]',
  mode TEXT NOT NULL DEFAULT 'full' CHECK (mode IN ('read', 'full')),
  rate_limit INTEGER NOT NULL DEFAULT 60,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_used_at TEXT,
  revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  key_id INTEGER NOT NULL,
  tool TEXT NOT NULL,
  ok INTEGER NOT NULL,
  ts INTEGER NOT NULL,
  account TEXT
);
CREATE INDEX IF NOT EXISTS audit_key_ts ON audit_log (key_id, ts);
