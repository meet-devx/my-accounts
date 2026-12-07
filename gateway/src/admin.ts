import { Hono } from "hono";
import { isAdmin } from "./auth.ts";
import { randomKey, sha256Hex } from "./crypto.ts";
import { encrypt } from "./crypto.ts";
import { clearToolCache } from "./surface.ts";
import { callUpstream } from "./upstream/client.ts";
import { assertPublicHttps, discover } from "./upstream/discover.ts";
import { beginConnect, finishConnect, getAccessToken, getUpstream, type ConnectionRow } from "./upstream/oauth.ts";
import type { Env } from "./types.ts";

export const admin = new Hono<{ Bindings: Env }>();

// The OAuth callback is hit by my browser and protected by a single-use random state, not the admin header.
admin.get("/oauth/callback", async (c) => {
  const url = new URL(c.req.url);
  if (url.searchParams.get("error")) return c.text(`The site returned an error: ${url.searchParams.get("error")} ${url.searchParams.get("error_description") ?? ""}`, 400);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state) return c.text("Missing code or state.", 400);
  try {
    const r = await finishConnect(c.env, url.origin, code, state);
    return c.text(`Connected ${r.slug} as "${r.label}" (refresh token: ${r.hasRefresh ? "yes" : "no"}, expires in: ${r.expiresIn ?? "n/a"}s).\nYou can close this tab.`);
  } catch (e) {
    return c.text(e instanceof Error ? e.message : "Connection failed", 400);
  }
});

admin.use("*", async (c, next) => {
  if (!isAdmin(c.env, c.req.raw)) return c.json({ error: "unauthorized" }, 401);
  await next();
});

admin.post("/upstreams/probe", async (c) => {
  const { url } = await c.req.json<{ url?: string }>().catch(() => ({} as { url?: string }));
  try {
    return c.json(await discover(String(url ?? "")));
  } catch (e) {
    return c.json({ error: e instanceof Error ? e.message : "probe failed" }, 400);
  }
});

admin.post("/upstreams", async (c) => {
  const b = await c.req.json<{ slug?: string; url?: string; header_name?: string; secret?: string }>().catch(() => ({} as { slug?: string; url?: string; header_name?: string; secret?: string }));
  const slug = String(b.slug ?? "").trim().toLowerCase();
  if (!/^[a-z][a-z0-9-]{0,30}$/.test(slug)) return c.json({ error: "slug must be lowercase letters/digits/dashes" }, 400);
  try {
    const url = assertPublicHttps(String(b.url ?? "")).toString();
    if (b.header_name || b.secret) {
      // Optional: a personal token I paste myself (e.g. from my account settings).
      if (!b.header_name || !b.secret || !/^[A-Za-z0-9-]+$/.test(b.header_name)) return c.json({ error: "header_name and secret are both required" }, 400);
      await c.env.DB.prepare("INSERT INTO upstreams (slug, url, auth_type, header_name, secret_enc) VALUES (?, ?, 'header', ?, ?)")
        .bind(slug, url, b.header_name, await encrypt(c.env.TOKEN_ENC_KEY, b.secret))
        .run();
      return c.json({ slug, url, auth_type: "header" }, 201);
    }
    const d = await discover(url);
    if (d.auth === "oauth" && d.registration === "unsupported") return c.json({ error: "Not supported — needs registration", discovery: d }, 400);
    if (d.auth === "unknown") return c.json({ error: "Could not determine how this server authenticates", discovery: d }, 400);
    await c.env.DB.prepare("INSERT INTO upstreams (slug, url, auth_type) VALUES (?, ?, ?)").bind(slug, d.url, d.auth).run();
    return c.json({ slug, url: d.url, auth_type: d.auth, registration: d.registration ?? null }, 201);
  } catch (e) {
    return c.json({ error: e instanceof Error && !/UNIQUE/.test(e.message) ? e.message : "cannot add upstream (slug already exists?)" }, 400);
  }
});

admin.get("/upstreams", async (c) => {
  const r = await c.env.DB.prepare("SELECT id, slug, url, auth_type, created_at FROM upstreams ORDER BY id").all();
  return c.json(r.results);
});

admin.delete("/upstreams/:slug", async (c) => {
  const up = await getUpstream(c.env, c.req.param("slug"));
  if (!up) return c.json({ error: "not found" }, 404);
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM connections WHERE upstream_id = ?").bind(up.id),
    c.env.DB.prepare("DELETE FROM oauth_pending WHERE upstream_id = ?").bind(up.id),
    c.env.DB.prepare("DELETE FROM upstreams WHERE id = ?").bind(up.id),
  ]);
  clearToolCache(up.slug);
  return c.json({ removed: true });
});

admin.put("/upstreams/:slug/access", async (c) => {
  const up = await getUpstream(c.env, c.req.param("slug"));
  if (!up) return c.json({ error: "not found" }, 404);
  const b = await c.req.json<{ tool?: string; access?: string }>().catch(() => ({} as { tool?: string; access?: string }));
  if (!b.tool || !["read", "write", "block", "default"].includes(String(b.access))) return c.json({ error: "tool and access (read|write|block|default) required" }, 400);
  const overrides = JSON.parse(up.tool_access_json || "{}") as Record<string, string>;
  if (b.access === "default") delete overrides[b.tool];
  else overrides[b.tool] = String(b.access);
  await c.env.DB.prepare("UPDATE upstreams SET tool_access_json = ? WHERE id = ?").bind(JSON.stringify(overrides), up.id).run();
  return c.json({ tool_access: overrides });
});

admin.delete("/connections/:slug/:label", async (c) => {
  const up = await getUpstream(c.env, c.req.param("slug"));
  if (!up) return c.json({ error: "not found" }, 404);
  const r = await c.env.DB.prepare("DELETE FROM connections WHERE upstream_id = ? AND account_label = ?").bind(up.id, c.req.param("label")).run();
  clearToolCache(up.slug);
  return r.meta.changes ? c.json({ removed: true }) : c.json({ error: "not found" }, 404);
});

admin.post("/connect", async (c) => {
  const b = await c.req.json<{ slug?: string; label?: string; scope?: string }>().catch(() => ({} as { slug?: string; label?: string; scope?: string }));
  try {
    const r = await beginConnect(c.env, new URL(c.req.url).origin, String(b.slug ?? ""), String(b.label ?? "default"), b.scope);
    return c.json(r);
  } catch (e) {
    return c.json({ error: e instanceof Error ? e.message : "cannot start connection" }, 400);
  }
});

admin.get("/connections", async (c) => {
  const r = await c.env.DB.prepare(
    "SELECT u.slug, c.account_label, c.expires_at, c.scopes, c.created_at FROM connections c JOIN upstreams u ON u.id = c.upstream_id ORDER BY c.id",
  ).all();
  return c.json(r.results);
});

// Admin-only passthrough used to test an upstream (e.g. tools/list, tools/call) before any key exists.
admin.post("/upstreams/:slug/rpc", async (c) => {
  const up = await getUpstream(c.env, c.req.param("slug"));
  if (!up) return c.json({ error: "not found" }, 404);
  const b = await c.req.json<{ method?: string; params?: unknown; account?: string }>().catch(() => ({} as { method?: string; params?: unknown; account?: string }));
  try {
    let token: string | null = null;
    if (up.auth_type === "oauth") {
      const conn = await c.env.DB.prepare("SELECT * FROM connections WHERE upstream_id = ? AND account_label = ?")
        .bind(up.id, b.account ?? "default")
        .first<ConnectionRow>();
      if (!conn) return c.json({ error: "no such connection" }, 404);
      token = await getAccessToken(c.env, up, conn);
    }
    return c.json(await callUpstream(up.url, token, String(b.method ?? "tools/list"), b.params ?? {}));
  } catch (e) {
    return c.json({ error: e instanceof Error ? e.message : "rpc failed" }, 502);
  }
});

admin.post("/keys", async (c) => {
  const body = await c.req.json<{ name?: string; providers?: string[]; accounts?: string[]; mode?: string; rate_limit?: number }>().catch(() => ({} as any));
  const name = String(body.name ?? "").trim();
  if (!name) return c.json({ error: "name is required" }, 400);
  const mode = body.mode === "full" ? "full" : "read"; // read-only unless full is asked for explicitly
  const known = new Set((await c.env.DB.prepare("SELECT slug FROM upstreams").all<{ slug: string }>()).results.map((r) => r.slug));
  const providers = body.providers?.length ? body.providers : ["*"];
  for (const p of providers) if (p !== "*" && !known.has(p)) return c.json({ error: `unknown upstream: ${p}` }, 400);
  const accounts = body.accounts?.length ? body.accounts : ["*"];
  const rate = Math.min(Math.max(Number(body.rate_limit) || 60, 1), 1000);
  const key = randomKey();
  const res = await c.env.DB.prepare("INSERT INTO api_keys (name, key_hash, providers_json, accounts_json, mode, rate_limit) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(name, await sha256Hex(key), JSON.stringify(providers), JSON.stringify(accounts), mode, rate)
    .run();
  // The plaintext key is returned exactly once.
  return c.json({ id: res.meta.last_row_id, name, mode, providers, accounts, rate_limit: rate, key }, 201);
});

admin.get("/keys", async (c) => {
  const r = await c.env.DB.prepare(
    "SELECT id, name, providers_json AS providers, accounts_json AS accounts, mode, rate_limit, created_at, last_used_at, revoked_at FROM api_keys ORDER BY id",
  ).all();
  return c.json(r.results);
});

admin.delete("/keys/:id", async (c) => {
  const r = await c.env.DB.prepare("UPDATE api_keys SET revoked_at = datetime('now') WHERE id = ? AND revoked_at IS NULL")
    .bind(Number(c.req.param("id")))
    .run();
  return r.meta.changes ? c.json({ revoked: true }) : c.json({ error: "not found or already revoked" }, 404);
});

admin.get("/audit", async (c) => {
  const limit = Math.min(Math.max(Number(c.req.query("limit")) || 50, 1), 500);
  const r = await c.env.DB.prepare(
    "SELECT a.id, k.name AS key_name, a.tool, a.account, a.ok, datetime(a.ts/1000, 'unixepoch') AS at FROM audit_log a LEFT JOIN api_keys k ON k.id = a.key_id ORDER BY a.id DESC LIMIT ?",
  )
    .bind(limit)
    .all();
  return c.json(r.results);
});
