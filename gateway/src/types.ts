export interface Env {
  DB: D1Database;
  ADMIN_SECRET: string;
  TOKEN_ENC_KEY: string; // base64, 32 bytes
}

export interface ApiKeyRow {
  id: number;
  name: string;
  providers_json: string; // allowed upstream slugs, or ["*"]
  accounts_json: string; // allowed account labels ("label" or "slug:label"), or ["*"]
  mode: "read" | "full";
  rate_limit: number;
}
