import type { Env } from "./types.ts";

export async function logCall(env: Env, keyId: number, tool: string, ok: boolean, account?: string | null): Promise<void> {
  await env.DB.prepare("INSERT INTO audit_log (key_id, tool, ok, ts, account) VALUES (?, ?, ?, ?, ?)")
    .bind(keyId, tool, ok ? 1 : 0, Date.now(), account ?? null)
    .run();
}

/** Returns true if the key is still under its per-minute limit. */
export async function underRateLimit(env: Env, keyId: number, limit: number): Promise<boolean> {
  const since = Date.now() - 60_000;
  const row = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE key_id = ? AND ts > ?")
    .bind(keyId, since)
    .first<{ n: number }>();
  return (row?.n ?? 0) < limit;
}
