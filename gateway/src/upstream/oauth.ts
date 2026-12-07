// OAuth 2.1 client for remote MCP servers using only zero-registration paths (DCR / CIMD).
import { decrypt, encrypt } from "../crypto.ts";
import type { Env } from "../types.ts";
import { discover, type Discovery } from "./discover.ts";

export interface UpstreamRow {
  id: number;
  slug: string;
  url: string;
  auth_type: "none" | "header" | "oauth";
  header_name: string | null;
  secret_enc: string | null;
  oauth_meta_json: string | null;
  client_id: string | null;
  client_secret_enc: string | null;
  tool_access_json: string;
}

export interface ConnectionRow {
  id: number;
  upstream_id: number;
  account_label: string;
  access_token_enc: string;
  refresh_token_enc: string | null;
  expires_at: number | null;
}

const PENDING_TTL_MS = 10 * 60_000;

function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export const clientMetadataUrl = (origin: string, slug: string) => `${origin}/.well-known/oauth-client/${slug}.json`;
export const callbackUrl = (origin: string) => `${origin}/admin/oauth/callback`;

/** The CIMD document: this URL *is* the client_id; no app is created anywhere. */
export function clientMetadata(origin: string, slug: string) {
  return {
    client_id: clientMetadataUrl(origin, slug),
    client_name: "My MCP Gateway",
    redirect_uris: [callbackUrl(origin)],
    grant_types: ["authorization_code", "refresh_token"],
    response_types: ["code"],
    token_endpoint_auth_method: "none",
  };
}

export async function getUpstream(env: Env, slug: string): Promise<UpstreamRow | null> {
  return env.DB.prepare("SELECT * FROM upstreams WHERE slug = ?").bind(slug).first<UpstreamRow>();
}

export async function challengeFor(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

async function pkcePair(): Promise<{ verifier: string; challenge: string }> {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  return { verifier, challenge: await challengeFor(verifier) };
}

async function registerClient(d: Discovery, origin: string): Promise<{ client_id: string; client_secret?: string }> {
  const r = await fetch(d.registrationEndpoint!, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      client_name: "My MCP Gateway",
      redirect_uris: [callbackUrl(origin)],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    }),
    signal: AbortSignal.timeout(15_000),
  });
  if (!r.ok) throw new Error(`Dynamic client registration was rejected (${r.status})`);
  return (await r.json()) as { client_id: string; client_secret?: string };
}

/** Starts a connection: returns the URL I open in my own browser to sign in as myself. */
export async function beginConnect(env: Env, origin: string, slug: string, label: string, scope?: string): Promise<{ url: string; registration: string }> {
  const up = await getUpstream(env, slug);
  if (!up) throw new Error(`Unknown upstream: ${slug}`);
  const d = await discover(up.url);
  if (d.auth !== "oauth") throw new Error(`Upstream does not use OAuth (${d.auth}): ${d.notes.join(" ")}`);
  if (d.registration === "unsupported" || !d.registration) throw new Error(`Not supported — needs registration. ${d.notes.join(" ")}`);

  let clientId: string;
  const prev = up.oauth_meta_json ? (JSON.parse(up.oauth_meta_json) as { registration?: string; redirectOrigin?: string }) : {};
  if (d.registration === "cimd") {
    clientId = clientMetadataUrl(origin, slug);
  } else if (up.client_id && prev.registration === "dcr" && prev.redirectOrigin === origin) {
    clientId = up.client_id; // already registered for this gateway URL: reuse instead of registering again
  } else {
    const reg = await registerClient(d, origin);
    clientId = reg.client_id;
    if (reg.client_secret) throw new Error("Server issued a client secret; only public clients are supported");
  }

  await env.DB.prepare("UPDATE upstreams SET client_id = ?, oauth_meta_json = ? WHERE id = ?")
    .bind(clientId, JSON.stringify({ tokenEndpoint: d.tokenEndpoint, resource: d.resource, registration: d.registration, redirectOrigin: origin }), up.id)
    .run();

  const { verifier, challenge } = await pkcePair();
  const state = crypto.randomUUID();
  await env.DB.prepare("DELETE FROM oauth_pending WHERE created_at < ?").bind(Date.now() - PENDING_TTL_MS).run();
  await env.DB.prepare("INSERT INTO oauth_pending (state, upstream_id, label, verifier, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(state, up.id, label, verifier, Date.now())
    .run();

  const u = new URL(d.authorizationEndpoint!);
  const p = new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: callbackUrl(origin),
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  });
  if (d.resource) p.set("resource", d.resource);
  if (scope) p.set("scope", scope);
  u.search = new URLSearchParams([...u.searchParams, ...p]).toString();
  return { url: u.toString(), registration: d.registration };
}

interface TokenResponse {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  scope?: string;
}

async function tokenRequest(tokenEndpoint: string, params: Record<string, string>): Promise<TokenResponse> {
  const r = await fetch(tokenEndpoint, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
    body: new URLSearchParams(params),
    signal: AbortSignal.timeout(15_000),
  });
  if (!r.ok) throw new Error(`Token endpoint returned ${r.status}`);
  const t = (await r.json()) as TokenResponse;
  if (!t.access_token) throw new Error("Token endpoint returned no access_token");
  return t;
}

/** Finishes the flow from the browser redirect and stores encrypted tokens. */
export async function finishConnect(env: Env, origin: string, code: string, state: string): Promise<{ slug: string; label: string; hasRefresh: boolean; expiresIn?: number }> {
  const pend = await env.DB.prepare("SELECT * FROM oauth_pending WHERE state = ?").bind(state).first<{ upstream_id: number; label: string; verifier: string; created_at: number }>();
  if (!pend || Date.now() - pend.created_at > PENDING_TTL_MS) throw new Error("Invalid or expired state. Start the connection again.");
  await env.DB.prepare("DELETE FROM oauth_pending WHERE state = ?").bind(state).run(); // single use

  const up = await env.DB.prepare("SELECT * FROM upstreams WHERE id = ?").bind(pend.upstream_id).first<UpstreamRow>();
  if (!up?.client_id || !up.oauth_meta_json) throw new Error("Upstream is not configured");
  const meta = JSON.parse(up.oauth_meta_json) as { tokenEndpoint: string; resource?: string };

  const t = await tokenRequest(meta.tokenEndpoint, {
    grant_type: "authorization_code",
    code,
    redirect_uri: callbackUrl(origin),
    client_id: up.client_id,
    code_verifier: pend.verifier,
    ...(meta.resource ? { resource: meta.resource } : {}),
  });

  const expiresAt = t.expires_in ? Date.now() + t.expires_in * 1000 : null;
  await env.DB.prepare(
    `INSERT INTO connections (upstream_id, account_label, access_token_enc, refresh_token_enc, expires_at, scopes) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(upstream_id, account_label) DO UPDATE SET access_token_enc = excluded.access_token_enc,
       refresh_token_enc = excluded.refresh_token_enc, expires_at = excluded.expires_at, scopes = excluded.scopes, created_at = datetime('now')`,
  )
    .bind(up.id, pend.label, await encrypt(env.TOKEN_ENC_KEY, t.access_token), t.refresh_token ? await encrypt(env.TOKEN_ENC_KEY, t.refresh_token) : null, expiresAt, t.scope ?? null)
    .run();
  return { slug: up.slug, label: pend.label, hasRefresh: !!t.refresh_token, expiresIn: t.expires_in };
}

const inflight = new Map<number, Promise<string>>();

/** Returns a valid access token, refreshing (and persisting a rotated refresh token) when needed. */
export function getAccessToken(env: Env, up: UpstreamRow, staleConn: ConnectionRow, force = false): Promise<string> {
  const existing = inflight.get(staleConn.id);
  if (existing) return existing;
  const p = (async () => {
    // Always work from the current row: the caller's copy may predate a refresh (refresh tokens rotate, so reusing an old one fails).
    const conn = (await env.DB.prepare("SELECT * FROM connections WHERE id = ?").bind(staleConn.id).first<ConnectionRow>()) ?? staleConn;
    const alreadyRefreshed = conn.access_token_enc !== staleConn.access_token_enc;
    const fresh = !conn.expires_at || conn.expires_at > Date.now() + 30_000;
    if (fresh && (!force || alreadyRefreshed)) return decrypt(env.TOKEN_ENC_KEY, conn.access_token_enc);
    if (!conn.refresh_token_enc || !up.client_id || !up.oauth_meta_json) throw new Error("Access token expired and no refresh token: reconnect this account");
    const meta = JSON.parse(up.oauth_meta_json) as { tokenEndpoint: string; resource?: string };
    const t = await tokenRequest(meta.tokenEndpoint, {
      grant_type: "refresh_token",
      refresh_token: await decrypt(env.TOKEN_ENC_KEY, conn.refresh_token_enc),
      client_id: up.client_id,
      ...(meta.resource ? { resource: meta.resource } : {}),
    }).catch(() => {
      throw new Error("Could not refresh the access token: reconnect this account");
    });
    await env.DB.prepare("UPDATE connections SET access_token_enc = ?, refresh_token_enc = COALESCE(?, refresh_token_enc), expires_at = ? WHERE id = ?")
      .bind(
        await encrypt(env.TOKEN_ENC_KEY, t.access_token),
        t.refresh_token ? await encrypt(env.TOKEN_ENC_KEY, t.refresh_token) : null,
        t.expires_in ? Date.now() + t.expires_in * 1000 : null,
        conn.id,
      )
      .run();
    return t.access_token;
  })().finally(() => inflight.delete(staleConn.id));
  inflight.set(staleConn.id, p);
  return p;
}
