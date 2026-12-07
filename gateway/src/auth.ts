import { sha256Hex, timingSafeEqual } from "./crypto.ts";
import type { ApiKeyRow, Env } from "./types.ts";

export function bearer(req: Request): string | null {
  const h = req.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(\S+)$/i.exec(h);
  return m ? m[1] : null;
}

/** Client key for /mcp: `Authorization: Bearer <key>` or `x-api-key: <key>`. Admin routes accept Bearer only. */
export function clientKey(req: Request): string | null {
  return bearer(req) ?? req.headers.get("x-api-key")?.trim() ?? null;
}

export async function authenticateKey(env: Env, req: Request): Promise<ApiKeyRow | null> {
  const token = clientKey(req);
  if (!token) return null;
  const hash = await sha256Hex(token);
  const row = await env.DB.prepare(
    "SELECT id, name, providers_json, accounts_json, mode, rate_limit FROM api_keys WHERE key_hash = ? AND revoked_at IS NULL",
  )
    .bind(hash)
    .first<ApiKeyRow>();
  if (!row) return null;
  await env.DB.prepare("UPDATE api_keys SET last_used_at = datetime('now') WHERE id = ?").bind(row.id).run();
  return row;
}

export function isAdmin(env: Env, req: Request): boolean {
  const token = bearer(req);
  if (!token || !env.ADMIN_SECRET) return false;
  return timingSafeEqual(token, env.ADMIN_SECRET);
}
