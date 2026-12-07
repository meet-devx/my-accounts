// End-to-end flow through the real Worker routes, with a spec-faithful mock of an MCP server + its OAuth server.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import app from "../src/index.ts";
import { clearToolCache } from "../src/surface.ts";
import { makeD1 } from "./d1shim.ts";

const ORIGIN = "https://gw.test";
const ADMIN = "admin-secret";
const env: any = { DB: makeD1(readFileSync(fileURLToPath(import.meta.url).replace(/test\/flow\.test\.ts$/, "schema.sql"), "utf8")), ADMIN_SECRET: ADMIN, TOKEN_ENC_KEY: Buffer.alloc(32, 5).toString("base64") };

// ---- mock world -----------------------------------------------------------------------------
const mock = {
  registrations: 0,
  challenge: "",
  codes: new Map<string, string>(), // code -> challenge
  validAccess: new Set<string>(),
  validRefresh: new Set<string>(),
  n: 0,
  refreshFails: false,
  tokenRequests: [] as Record<string, string>[],
  toolCalls: [] as { token: string; name: string; args: any }[],
};
const json = (o: unknown, init: ResponseInit = {}) => new Response(JSON.stringify(o), { ...init, headers: { "content-type": "application/json", ...(init.headers ?? {}) } });
const sha256b64url = (v: string) => createHash("sha256").update(v).digest("base64url");

const mockTools = [
  { name: "get_item", description: "read an item", inputSchema: { type: "object", properties: { id: { type: "string" } } }, annotations: { readOnlyHint: true } },
  { name: "delete_item", description: "delete an item", inputSchema: { type: "object", properties: { id: { type: "string" } } } },
];

function mockMcp(body: any, auth: string | null): Response {
  const token = auth?.replace(/^Bearer /, "") ?? "";
  if (body.method === "initialize") return json({ jsonrpc: "2.0", id: body.id, result: { protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "mock", version: "1" } } }, { headers: { "mcp-session-id": "s1" } });
  if (body.method === "notifications/initialized") return new Response(null, { status: 202 });
  if (!mock.validAccess.has(token)) return json({ error: "invalid_token" }, { status: 401, headers: { "www-authenticate": 'Bearer resource_metadata="https://mcp.mock.test/.well-known/oauth-protected-resource"' } });
  if (body.method === "tools/list") return json({ jsonrpc: "2.0", id: body.id, result: { tools: mockTools } });
  if (body.method === "tools/call") {
    mock.toolCalls.push({ token, name: body.params.name, args: body.params.arguments });
    const msg = { jsonrpc: "2.0", id: body.id, result: { content: [{ type: "text", text: `ok:${body.params.name}` }] } };
    // answer as an event stream to exercise SSE parsing
    return new Response(`event: message\ndata: ${JSON.stringify(msg)}\n\n`, { headers: { "content-type": "text/event-stream" } });
  }
  return json({ jsonrpc: "2.0", id: body.id, error: { code: -32601, message: "nope" } });
}

function mockToken(form: URLSearchParams): Response {
  mock.tokenRequests.push(Object.fromEntries(form));
  if (form.get("grant_type") === "authorization_code") {
    const ch = mock.codes.get(form.get("code") ?? "");
    if (!ch || sha256b64url(form.get("code_verifier") ?? "") !== ch) return json({ error: "invalid_grant" }, { status: 400 });
    if (form.get("client_id") !== "cid-1" || form.get("redirect_uri") !== `${ORIGIN}/admin/oauth/callback` || form.get("resource") !== "https://mcp.mock.test/mcp") return json({ error: "invalid_request" }, { status: 400 });
    mock.codes.delete(form.get("code")!);
  } else if (form.get("grant_type") === "refresh_token") {
    if (mock.refreshFails || !mock.validRefresh.has(form.get("refresh_token") ?? "")) return json({ error: "invalid_grant" }, { status: 400 });
    mock.validRefresh.delete(form.get("refresh_token")!); // rotation: old refresh token dies
  } else return json({ error: "unsupported_grant_type" }, { status: 400 });
  const n = ++mock.n;
  mock.validAccess.add(`at-${n}`);
  mock.validRefresh.add(`rt-${n}`);
  return json({ access_token: `at-${n}`, refresh_token: `rt-${n}`, expires_in: 3600 });
}

const realFetch = globalThis.fetch;
before(() => {
  globalThis.fetch = (async (input: any, init?: RequestInit) => {
    const url = new URL(typeof input === "string" ? input : input.url ?? String(input));
    const u = url.origin + url.pathname;
    const body = init?.body;
    const headers = new Headers(init?.headers);
    if (u === "https://mcp.mock.test/mcp") return mockMcp(JSON.parse(String(body)), headers.get("authorization"));
    if (u === "https://mcp.mock.test/.well-known/oauth-protected-resource") return json({ resource: "https://mcp.mock.test/mcp", authorization_servers: ["https://auth.mock.test"] });
    if (u === "https://auth.mock.test/.well-known/oauth-authorization-server")
      return json({ issuer: "https://auth.mock.test", authorization_endpoint: "https://auth.mock.test/authorize", token_endpoint: "https://auth.mock.test/token", registration_endpoint: "https://auth.mock.test/register", code_challenge_methods_supported: ["S256"], grant_types_supported: ["authorization_code", "refresh_token"], token_endpoint_auth_methods_supported: ["none"] });
    if (u === "https://auth.mock.test/register") {
      mock.registrations++;
      const reg = JSON.parse(String(body));
      assert.deepEqual(reg.redirect_uris, [`${ORIGIN}/admin/oauth/callback`]);
      assert.equal(reg.token_endpoint_auth_method, "none");
      return json({ client_id: "cid-1" }, { status: 201 });
    }
    if (u === "https://auth.mock.test/token") return mockToken(new URLSearchParams(String(body)));
    // a site that needs a pre-registered client (no DCR, no CIMD)
    if (u === "https://mcp.closed.test/mcp") return json({}, { status: 401, headers: { "www-authenticate": 'Bearer resource_metadata="https://mcp.closed.test/pr"' } });
    if (u === "https://mcp.closed.test/pr") return json({ resource: "https://mcp.closed.test/mcp", authorization_servers: ["https://auth.closed.test"] });
    if (u === "https://auth.closed.test/.well-known/oauth-authorization-server")
      return json({ authorization_endpoint: "https://auth.closed.test/a", token_endpoint: "https://auth.closed.test/t", code_challenge_methods_supported: ["S256"], grant_types_supported: ["authorization_code"] });
    return new Response("not found", { status: 404 });
  }) as typeof fetch;
});
after(() => {
  globalThis.fetch = realFetch;
});

// ---- helpers ---------------------------------------------------------------------------------
const admin = (method: string, path: string, body?: unknown) =>
  app.fetch(new Request(`${ORIGIN}/admin${path}`, { method, headers: { authorization: `Bearer ${ADMIN}`, "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) }), env);
const mcp = async (key: string, method: string, params?: unknown) => {
  const r = await app.fetch(new Request(`${ORIGIN}/mcp`, { method: "POST", headers: { "x-api-key": key, "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }), env);
  return r.json() as Promise<any>;
};
/** Plays the part of my browser: reads the authorize URL, "approves", and hits the callback. */
async function signIn(label: string) {
  const r = await (await admin("POST", "/connect", { slug: "mock", label })).json() as any;
  const url = new URL(r.url);
  assert.equal(url.origin + url.pathname, "https://auth.mock.test/authorize");
  assert.equal(url.searchParams.get("code_challenge_method"), "S256");
  assert.equal(url.searchParams.get("resource"), "https://mcp.mock.test/mcp");
  const code = `code-${label}`;
  mock.codes.set(code, url.searchParams.get("code_challenge")!);
  const state = url.searchParams.get("state")!;
  const cb = await app.fetch(new Request(`${ORIGIN}/admin/oauth/callback?code=${code}&state=${state}`), env);
  return { cb, state, code };
}
const names = (r: any) => r.result.tools.map((t: any) => t.name).sort();
const rows = (sql: string, ...p: any[]) => env.DB._raw.prepare(sql).all(...p) as any[];

// ---- tests (order matters: they share one gateway + one mock world) ------------------------------
let readKey = "", fullKey = "";

test("add upstream: discovery picks DCR; closed sites, http and private hosts are refused", async () => {
  const ok = await admin("POST", "/upstreams", { slug: "mock", url: "https://mcp.mock.test/mcp" });
  assert.equal(ok.status, 201);
  assert.equal(((await ok.json()) as any).registration, "dcr");
  const closed = await admin("POST", "/upstreams", { slug: "closed", url: "https://mcp.closed.test/mcp" });
  assert.equal(closed.status, 400);
  assert.match(((await closed.json()) as any).error, /needs registration/i);
  assert.equal((await admin("POST", "/upstreams", { slug: "x1", url: "http://mcp.mock.test/mcp" })).status, 400);
  assert.equal((await admin("POST", "/upstreams", { slug: "x2", url: "https://127.0.0.1/mcp" })).status, 400);
  assert.equal((await admin("POST", "/upstreams", { slug: "Bad Slug", url: "https://mcp.mock.test/mcp" })).status, 400);
});

test("admin routes require the admin secret; the callback is public but needs a valid state", async () => {
  assert.equal((await app.fetch(new Request(`${ORIGIN}/admin/upstreams`), env)).status, 401);
  assert.equal((await app.fetch(new Request(`${ORIGIN}/admin/oauth/callback?code=x&state=bogus`), env)).status, 400);
});

test("sign-in: PKCE code exchange stores encrypted tokens; state is single-use", async () => {
  const { cb, state, code } = await signIn("a");
  assert.equal(cb.status, 200);
  assert.match(await cb.text(), /Connected mock as "a" \(refresh token: yes/);
  assert.equal(mock.registrations, 1);
  const c = rows("SELECT * FROM connections")[0];
  assert.ok(!c.access_token_enc.includes("at-1") && !c.refresh_token_enc.includes("rt-1"), "tokens must be ciphertext");
  assert.ok(c.expires_at > Date.now());
  const again = await app.fetch(new Request(`${ORIGIN}/admin/oauth/callback?code=${code}&state=${state}`), env);
  assert.equal(again.status, 400);
  // a tampered code_verifier would have failed at the token endpoint; a replayed state is rejected before that
});

test("keys: read-only by default; read keys see only readOnlyHint tools and cannot call writes", async () => {
  readKey = ((await (await admin("POST", "/keys", { name: "reader" })).json()) as any).key;
  fullKey = ((await (await admin("POST", "/keys", { name: "writer", mode: "full" })).json()) as any).key;
  assert.deepEqual(names(await mcp(readKey, "tools/list")), ["mock__get_item"]);
  assert.deepEqual(names(await mcp(fullKey, "tools/list")), ["mock__delete_item", "mock__get_item"]);
  const call = await mcp(readKey, "tools/call", { name: "mock__get_item", arguments: { id: "1" } });
  assert.equal(call.result.content[0].text, "ok:get_item"); // SSE body parsed
  const blocked = await mcp(readKey, "tools/call", { name: "mock__delete_item", arguments: {} });
  assert.equal(blocked.error.code, -32602);
  assert.equal((await mcp(fullKey, "tools/call", { name: "mock__delete_item", arguments: {} })).result.content[0].text, "ok:delete_item");
  assert.equal(mock.toolCalls.at(-1)!.token, "at-1");
});

test("override: set-access can promote a tool to read or block it entirely", async () => {
  await admin("PUT", "/upstreams/mock/access", { tool: "delete_item", access: "block" });
  clearToolCache();
  assert.deepEqual(names(await mcp(fullKey, "tools/list")), ["mock__get_item"]);
  await admin("PUT", "/upstreams/mock/access", { tool: "delete_item", access: "default" });
  clearToolCache();
  assert.equal(names(await mcp(fullKey, "tools/list")).length, 2);
});

test("expired access token is refreshed, the rotated refresh token is persisted, the old one dies", async () => {
  env.DB._raw.prepare("UPDATE connections SET expires_at = ?").run(Date.now() - 1000);
  const r = await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: {} });
  assert.equal(r.result.content[0].text, "ok:get_item");
  assert.equal(mock.toolCalls.at(-1)!.token, "at-2");
  assert.equal(mock.tokenRequests.at(-1)!.grant_type, "refresh_token");
  assert.equal(mock.tokenRequests.at(-1)!.refresh_token, "rt-1");
  assert.equal(mock.tokenRequests.at(-1)!.resource, "https://mcp.mock.test/mcp");
  assert.ok(!mock.validRefresh.has("rt-1"));
  // the next call must use the stored rotated token without refreshing again
  const before = mock.tokenRequests.length;
  await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: {} });
  assert.equal(mock.tokenRequests.length, before);
});

test("upstream revokes the token early (401): one forced refresh + retry succeeds", async () => {
  mock.validAccess.delete("at-2");
  clearToolCache();
  const r = await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: {} });
  assert.equal(r.result.content[0].text, "ok:get_item");
  assert.equal(mock.toolCalls.at(-1)!.token, "at-3");
});

test("refresh failure gives a clear 'reconnect' error instead of a crash", async () => {
  mock.validAccess.delete("at-3");
  mock.refreshFails = true;
  clearToolCache();
  const r = await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: {} });
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /reconnect this account/);
  mock.refreshFails = false;
});

test("second sign-in reuses the registered client (no new registration) and adds a second account", async () => {
  const regs = mock.registrations;
  const { cb } = await signIn("b");
  assert.equal(cb.status, 200);
  assert.equal(mock.registrations, regs);
  clearToolCache();
  const list = await mcp(fullKey, "tools/list");
  const get = list.result.tools.find((t: any) => t.name === "mock__get_item");
  assert.deepEqual(get.inputSchema.properties.account.enum, ["a", "b"]);
  const missing = await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: {} });
  assert.match(missing.result.content[0].text, /Specify "account"/);
  const bad = await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: { account: "zzz" } });
  assert.match(bad.result.content[0].text, /Unknown account/);
});

test("account allowlist: a key limited to account b only sees/uses b; account arg is stripped before forwarding", async () => {
  const k = ((await (await admin("POST", "/keys", { name: "only-b", accounts: ["b"], mode: "full" })).json()) as any).key;
  clearToolCache();
  const list = await mcp(k, "tools/list");
  assert.equal(list.result.tools[0].inputSchema.properties.account, undefined); // single account => no selector
  const r = await mcp(k, "tools/call", { name: "mock__get_item", arguments: { id: "9" } });
  assert.equal(r.result.content[0].text, "ok:get_item");
  assert.deepEqual(mock.toolCalls.at(-1)!.args, { id: "9" });
  const two = await mcp(fullKey, "tools/call", { name: "mock__get_item", arguments: { account: "b", id: "7" } });
  assert.equal(two.result.content[0].text, "ok:get_item");
  assert.deepEqual(mock.toolCalls.at(-1)!.args, { id: "7" }); // `account` removed
  const up = ((await (await admin("POST", "/keys", { name: "nothing", providers: ["mock"], accounts: ["nobody"] })).json()) as any).key;
  assert.deepEqual((await mcp(up, "tools/list")).result.tools, []);
});

test("revoked or missing keys get 401; audit rows carry tool + account but no content", async () => {
  const id = rows("SELECT id FROM api_keys WHERE name = 'reader'")[0].id;
  assert.equal((await admin("DELETE", `/keys/${id}`)).status, 200);
  const r = await app.fetch(new Request(`${ORIGIN}/mcp`, { method: "POST", headers: { "x-api-key": readKey }, body: "{}" }), env);
  assert.equal(r.status, 401);
  assert.equal((await app.fetch(new Request(`${ORIGIN}/mcp`, { method: "POST", body: "{}" }), env)).status, 401);
  const audit = rows("SELECT * FROM audit_log");
  assert.ok(audit.length > 3 && audit.every((a) => !JSON.stringify(a).includes("ok:")));
  assert.ok(audit.some((a) => a.account === "b"));
});

test("disconnecting an account removes its tokens", async () => {
  assert.equal((await admin("DELETE", "/connections/mock/b")).status, 200);
  assert.equal(rows("SELECT * FROM connections WHERE account_label = 'b'").length, 0);
  assert.equal((await admin("DELETE", "/connections/mock/b")).status, 404);
});
