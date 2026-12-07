// Read-only discovery of how a remote MCP server authenticates (MCP authorization spec).
// Hard rule: only zero-registration paths are supported — DCR or CIMD. Anything else is "unsupported".

export interface Discovery {
  url: string;
  auth: "none" | "oauth" | "unknown";
  resource?: string;
  scopes?: string[];
  issuer?: string;
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  registrationEndpoint?: string;
  registration?: "dcr" | "cimd" | "unsupported";
  notes: string[];
}

/** https only, no loopback / private / IP-literal hosts (SSRF guard for admin-supplied URLs). */
export function assertPublicHttps(raw: string): URL {
  const u = new URL(raw);
  if (u.protocol !== "https:") throw new Error("Only https URLs are allowed");
  const h = u.hostname.toLowerCase();
  const ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(h);
  if (ipv4 || h.includes(":") || h === "localhost" || h.endsWith(".local") || h.endsWith(".internal") || !h.includes(".")) {
    throw new Error("Host is not allowed (private or IP address)");
  }
  return u;
}

async function getJson(url: string): Promise<any | null> {
  try {
    assertPublicHttps(url);
    const r = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(10_000) });
    if (!r.ok) return null;
    return await r.json();
  } catch {
    return null;
  }
}

export function parseResourceMetadataUrl(wwwAuthenticate: string | null): string | null {
  const m = wwwAuthenticate?.match(/resource_metadata="?([^",\s]+)"?/i);
  return m ? m[1] : null;
}

/** Candidate metadata URLs for an issuer (RFC 8414 path-insertion form first, then OpenID). */
export function authServerMetadataUrls(issuer: string): string[] {
  const u = new URL(issuer);
  const path = u.pathname === "/" ? "" : u.pathname.replace(/\/$/, "");
  const out = [`${u.origin}/.well-known/oauth-authorization-server${path}`, `${u.origin}/.well-known/openid-configuration${path}`];
  if (path) out.push(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
  return out;
}

export function chooseRegistration(meta: any): "dcr" | "cimd" | "unsupported" {
  if (!meta?.authorization_endpoint || !meta?.token_endpoint) return "unsupported";
  const s256 = (meta.code_challenge_methods_supported ?? []).includes("S256");
  const grants: string[] = meta.grant_types_supported ?? ["authorization_code"];
  const publicOk = !meta.token_endpoint_auth_methods_supported || meta.token_endpoint_auth_methods_supported.includes("none");
  if (!s256 || !grants.includes("authorization_code") || !publicOk) return "unsupported";
  if (meta.registration_endpoint) return "dcr";
  if (meta.client_id_metadata_document_supported === true) return "cimd";
  return "unsupported";
}

export async function discover(rawUrl: string): Promise<Discovery> {
  const url = assertPublicHttps(rawUrl).toString();
  const d: Discovery = { url, auth: "unknown", notes: [] };

  const probe = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
      params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mcp-gateway-probe", version: "0.1" } },
    }),
    signal: AbortSignal.timeout(15_000),
  }).catch((e) => {
    d.notes.push(`Probe request failed: ${e instanceof Error ? e.message : "error"}`);
    return null;
  });
  if (!probe) return d;
  // Some servers (e.g. Shopify) answer `initialize` publicly and only demand auth on tool calls,
  // so a 200 does not prove the server is public: still look for OAuth metadata below.
  if (!probe.ok && probe.status !== 401) {
    d.notes.push(`Unexpected status ${probe.status} on probe.`);
    return d;
  }

  const u = new URL(url);
  const prUrls = [
    probe.status === 401 ? parseResourceMetadataUrl(probe.headers.get("www-authenticate")) : null,
    `${u.origin}/.well-known/oauth-protected-resource${u.pathname === "/" ? "" : u.pathname}`,
    `${u.origin}/.well-known/oauth-protected-resource`,
  ].filter((x): x is string => !!x);
  let pr: any = null;
  for (const c of prUrls) {
    pr = await getJson(c);
    if (pr?.authorization_servers?.length) break;
  }
  if (!pr?.authorization_servers?.length) {
    if (probe.ok) {
      d.auth = "none";
      d.notes.push("Server answered without credentials and advertises no OAuth (public MCP).");
    } else {
      d.notes.push("No protected-resource metadata found.");
      d.registration = "unsupported";
    }
    return d;
  }
  if (probe.ok) d.notes.push("initialize is public but the server advertises OAuth (auth is enforced on tool calls).");
  d.auth = "oauth";
  d.resource = pr.resource ?? url;
  d.scopes = pr.scopes_supported;

  let meta: any = null;
  for (const c of authServerMetadataUrls(pr.authorization_servers[0])) {
    meta = await getJson(c);
    if (meta?.token_endpoint) break;
  }
  if (!meta?.token_endpoint) {
    d.notes.push("No authorization-server metadata found.");
    d.registration = "unsupported";
    return d;
  }
  d.issuer = meta.issuer;
  d.authorizationEndpoint = meta.authorization_endpoint;
  d.tokenEndpoint = meta.token_endpoint;
  d.registrationEndpoint = meta.registration_endpoint;
  d.registration = chooseRegistration(meta);
  if (d.registration === "unsupported") d.notes.push("Needs a pre-registered client (or lacks PKCE/public-client support): not supported by the gateway.");
  return d;
}
