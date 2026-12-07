ALTER TABLE api_keys ADD COLUMN accounts_json TEXT NOT NULL DEFAULT '["*"]';
ALTER TABLE audit_log ADD COLUMN account TEXT;
