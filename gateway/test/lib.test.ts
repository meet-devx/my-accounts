import { test } from "node:test";
import assert from "node:assert/strict";
import { decrypt, encrypt, hmacHex, randomKey, sha256Hex, timingSafeEqual } from "../src/crypto.ts";

const KEY = Buffer.alloc(32, 7).toString("base64");

test("encrypt/decrypt round-trips and is not deterministic", async () => {
  const a = await encrypt(KEY, "refresh-token-123");
  const b = await encrypt(KEY, "refresh-token-123");
  assert.notEqual(a, b);
  assert.ok(!a.includes("refresh-token"));
  assert.equal(await decrypt(KEY, a), "refresh-token-123");
});

test("decrypt fails with the wrong key or tampered data", async () => {
  const ct = await encrypt(KEY, "secret");
  await assert.rejects(decrypt(Buffer.alloc(32, 9).toString("base64"), ct));
  const [iv, body] = ct.split(".");
  await assert.rejects(decrypt(KEY, `${iv}.${body.slice(0, -4)}AAAA`));
});

test("key helpers", async () => {
  assert.match(randomKey(), /^mgw_[A-Za-z0-9_-]{43}$/);
  assert.equal((await sha256Hex("abc")).length, 64);
  assert.equal(await hmacHex(KEY, "x"), await hmacHex(KEY, "x"));
  assert.ok(timingSafeEqual("abc", "abc"));
  assert.ok(!timingSafeEqual("abc", "abd"));
  assert.ok(!timingSafeEqual("abc", "abcd"));
});

import { clientKey } from "../src/auth.ts";

test("clientKey accepts Bearer or x-api-key", () => {
  const r = (h: Record<string, string>) => new Request("https://x/mcp", { headers: h });
  assert.equal(clientKey(r({ authorization: "Bearer abc" })), "abc");
  assert.equal(clientKey(r({ "x-api-key": " def " })), "def");
  assert.equal(clientKey(r({ authorization: "Bearer abc", "x-api-key": "def" })), "abc");
  assert.equal(clientKey(r({})), null);
});

import { assertPublicHttps, authServerMetadataUrls, chooseRegistration, parseResourceMetadataUrl } from "../src/upstream/discover.ts";
import { parseRpcBody } from "../src/upstream/client.ts";
import { challengeFor } from "../src/upstream/oauth.ts";
import { accountAllowed, capResult, classify, parseOverrides, parseSurfaceName, surfaceName, upstreamAllowed, withAccount } from "../src/surface.ts";

test("discovery: resource_metadata header, metadata URL forms, registration choice", () => {
  assert.equal(parseResourceMetadataUrl('Bearer resource_metadata="https://a.com/.well-known/oauth-protected-resource", error="invalid_token"'), "https://a.com/.well-known/oauth-protected-resource");
  assert.equal(parseResourceMetadataUrl(null), null);
  assert.deepEqual(authServerMetadataUrls("https://setup.shopify.com/auth").slice(0, 2), [
    "https://setup.shopify.com/.well-known/oauth-authorization-server/auth",
    "https://setup.shopify.com/.well-known/openid-configuration/auth",
  ]);
  assert.equal(authServerMetadataUrls("https://x.com")[0], "https://x.com/.well-known/oauth-authorization-server");
  const base = { authorization_endpoint: "https://a/authz", token_endpoint: "https://a/token", code_challenge_methods_supported: ["S256"], grant_types_supported: ["authorization_code", "refresh_token"], token_endpoint_auth_methods_supported: ["none"] };
  assert.equal(chooseRegistration({ ...base, registration_endpoint: "https://a/register" }), "dcr");
  assert.equal(chooseRegistration({ ...base, client_id_metadata_document_supported: true }), "cimd");
  assert.equal(chooseRegistration(base), "unsupported"); // needs a pre-registered client
  assert.equal(chooseRegistration({ ...base, registration_endpoint: "x", code_challenge_methods_supported: ["plain"] }), "unsupported");
  assert.equal(chooseRegistration({ ...base, registration_endpoint: "x", token_endpoint_auth_methods_supported: ["client_secret_basic"] }), "unsupported");
  assert.equal(chooseRegistration({}), "unsupported");
});

test("assertPublicHttps blocks http, localhost, private and IP hosts", () => {
  assert.equal(assertPublicHttps("https://mcp.example.com/mcp").hostname, "mcp.example.com");
  for (const bad of ["http://mcp.example.com", "https://localhost/x", "https://127.0.0.1/x", "https://10.0.0.5/x", "https://[::1]/x", "https://intranet/x", "https://box.internal/x"]) {
    assert.throws(() => assertPublicHttps(bad), bad);
  }
});

test("PKCE challenge matches the RFC 7636 example", async () => {
  assert.equal(await challengeFor("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
});

test("parseRpcBody handles JSON and SSE responses", () => {
  assert.equal(parseRpcBody("application/json", '{"jsonrpc":"2.0","id":2,"result":{"a":1}}', 2).result.a, 1);
  assert.equal(parseRpcBody("application/json", '[{"id":1},{"id":2,"result":{"b":2}}]', 2).result.b, 2);
  const sse = 'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/x"}\n\nevent: message\ndata: {"jsonrpc":"2.0","id":2,"result":{"c":3}}\n\n';
  assert.equal(parseRpcBody("text/event-stream", sse, 2).result.c, 3);
  assert.throws(() => parseRpcBody("text/event-stream", "data: {\"id\":9}\n\n", 2), /No response/);
});

test("tool names are namespaced and parsed back", () => {
  assert.equal(surfaceName("linear", "list_issues"), "linear__list_issues");
  assert.deepEqual(parseSurfaceName("linear__list_issues"), { slug: "linear", tool: "list_issues" });
  assert.deepEqual(parseSurfaceName("a__b__c"), { slug: "a", tool: "b__c" });
  for (const bad of ["nope", "__x", "x__", 5, undefined]) assert.equal(parseSurfaceName(bad), null);
});

test("read/write classification: read only if announced, overrides win, default write", () => {
  assert.equal(classify({ name: "a", annotations: { readOnlyHint: true } }, {}), "read");
  assert.equal(classify({ name: "a" }, {}), "write");
  assert.equal(classify({ name: "a", annotations: { readOnlyHint: false } }, {}), "write");
  assert.equal(classify({ name: "a", annotations: { readOnlyHint: true } }, { a: "block" }), "block");
  assert.equal(classify({ name: "a" }, { a: "read" }), "read");
  assert.deepEqual(parseOverrides('{"a":"read","b":"nope","c":"block"}'), { a: "read", c: "block" });
  assert.deepEqual(parseOverrides("not json"), {});
});

test("allowlists for upstreams and accounts", () => {
  assert.ok(upstreamAllowed(["*"], "x") && upstreamAllowed(["x"], "x") && !upstreamAllowed(["y"], "x"));
  assert.ok(accountAllowed(["*"], "s", "a") && accountAllowed(["a"], "s", "a") && accountAllowed(["s:a"], "s", "a"));
  assert.ok(!accountAllowed(["t:a"], "s", "a") && !accountAllowed(["b"], "s", "a"));
});

test("withAccount only adds the argument for multi-account upstreams", () => {
  const schema = { type: "object", properties: { q: { type: "string" } } };
  assert.equal(withAccount(schema, ["one"]), schema);
  const multi = withAccount(schema, ["a", "b"]) as any;
  assert.deepEqual(multi.properties.account.enum, ["a", "b"]);
  assert.ok(multi.properties.q);
  assert.equal((withAccount(undefined, ["a", "b"]) as any).type, "object");
});

test("capResult truncates text across content items", () => {
  const r = capResult({ content: [{ type: "text", text: "a".repeat(10) }, { type: "text", text: "b".repeat(10) }, { type: "image", data: "x" }] }, 12);
  assert.equal(r.content[0].text.length, 10);
  assert.ok(r.content[1].text.startsWith("bb") && r.content[1].text.includes("truncated"));
  assert.equal(r.content[2].type, "image");
  assert.deepEqual(capResult({ x: 1 }, 5), { x: 1 });
});
