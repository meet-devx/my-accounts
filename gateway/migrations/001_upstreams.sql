-- Generic upstream MCP support. The old per-provider `connections` table was never populated.
DROP TABLE IF EXISTS connections;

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
