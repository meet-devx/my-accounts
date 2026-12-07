// The merged tool surface: tools from every upstream MCP a key may use, namespaced `<slug>__<tool>`.
import { decrypt } from "./crypto.ts";
import type { ApiKeyRow, Env } from "./types.ts";
import { callUpstream, UpstreamError } from "./upstream/client.ts";
import { getAccessToken, type ConnectionRow, type UpstreamRow } from "./upstream/oauth.ts";

export type Access = "read" | "write" | "block";

export interface UpstreamTool {
  name: string;
  description?: string;
  inputSchema?: Record<string, any>;
  annotations?: { readOnlyHint?: boolean };
}

export interface SurfaceTool {
  slug: string;
  upstreamTool: string;
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  access: "read" | "write";
  accounts: string[];
}

const SEP = "__";
const TOOLS_TTL_MS = 5 * 60_000;
const MAX_TOOL_PAGES = 5;

export const surfaceName = (slug: string, tool: string) => `${slug}${SEP}${tool}`;

export function parseSurfaceName(name: unknown): { slug: string; tool: string } | null {
  if (typeof name !== "string") return null;
  const i = name.indexOf(SEP);
  if (i <= 0 || i + SEP.length >= name.length) return null;
  return { slug: name.slice(0, i), tool: name.slice(i + SEP.length) };
}

export function parseList(json: string | null | undefined, fallback: string[] = []): string[] {
  try {
    const v = JSON.parse(json ?? "");
    return Array.isArray(v) ? v.map(String) : fallback;
  } catch {
    return fallback;
  }
}

export function parseOverrides(json: string | null | undefined): Record<string, Access> {
  try {
    const v = JSON.parse(json ?? "{}");
    const out: Record<string, Access> = {};
    for (const [k, a] of Object.entries(v ?? {})) if (a === "read" || a === "write" || a === "block") out[k] = a;
    return out;
  } catch {
    return {};
  }
}

export const upstreamAllowed = (allowed: string[], slug: string) => allowed.includes("*") || allowed.includes(slug);
export const accountAllowed = (allowed: string[], slug: string, label: string) =>
  allowed.includes("*") || allowed.includes(label) || allowed.includes(`${slug}:${label}`);

/** read only when the server says so (or I override); everything else is treated as a write. */
export function classify(tool: UpstreamTool, overrides: Record<string, Access>): Access {
  return overrides[tool.name] ?? (tool.annotations?.readOnlyHint === true ? "read" : "write");
}

/** Adds an optional `account` argument when an upstream has several accounts (e.g. several stores). */
export function withAccount(schema: Record<string, any> | undefined, labels: string[]): Record<string, unknown> {
  const base = schema && typeof schema === "object" ? schema : { type: "object", properties: {} };
  if (labels.length < 2) return base;
  return {
    ...base,
    properties: {
      ...(base.properties ?? {}),
      account: { type: "string", enum: labels, description: `Which connected account to use (required): ${labels.join(", ")}` },
    },
  };
}

/** Cap total text returned to the client. */
export function capResult(result: any, maxChars: number): any {
  if (!result || !Array.isArray(result.content)) return result;
  let used = 0;
  const content = result.content.map((c: any) => {
    if (c?.type !== "text" || typeof c.text !== "string") return c;
    const room = Math.max(maxChars - used, 0);
    used += c.text.length;
    return c.text.length > room ? { ...c, text: c.text.slice(0, room) + "\n…[truncated]" } : c;
  });
  return { ...result, content };
}

interface Target {
  up: UpstreamRow;
  conns: ConnectionRow[];
}

async function targetsFor(env: Env, key: ApiKeyRow): Promise<Target[]> {
  const allowedUp = parseList(key.providers_json, ["*"]);
  const allowedAcc = parseList(key.accounts_json, ["*"]);
  const ups = (await env.DB.prepare("SELECT * FROM upstreams ORDER BY id").all<UpstreamRow>()).results;
  const conns = (await env.DB.prepare("SELECT * FROM connections ORDER BY id").all<ConnectionRow>()).results;
  return ups
    .filter((u) => upstreamAllowed(allowedUp, u.slug))
    .map((up) => ({ up, conns: conns.filter((c) => c.upstream_id === up.id && accountAllowed(allowedAcc, up.slug, c.account_label)) }))
    .filter((t) => t.up.auth_type !== "oauth" || t.conns.length > 0);
}

const labelsOf = (t: Target) => (t.up.auth_type === "oauth" ? t.conns.map((c) => c.account_label) : ["default"]);

async function credential(env: Env, up: UpstreamRow, conn?: ConnectionRow, force = false): Promise<{ token: string | null; headers: Record<string, string> }> {
  if (up.auth_type === "oauth") {
    if (!conn) throw new Error("No connected account");
    return { token: await getAccessToken(env, up, conn, force), headers: {} };
  }
  if (up.auth_type === "header" && up.header_name && up.secret_enc) {
    return { token: null, headers: { [up.header_name]: await decrypt(env.TOKEN_ENC_KEY, up.secret_enc) } };
  }
  return { token: null, headers: {} };
}

/** Calls upstream; if it rejects an OAuth token (revoked/expired early), refreshes once and retries. */
async function callWithRetry(env: Env, up: UpstreamRow, conn: ConnectionRow | undefined, method: string, params: unknown): Promise<any> {
  const first = await credential(env, up, conn);
  try {
    return await callUpstream(up.url, first.token, method, params, first.headers);
  } catch (e) {
    if (!(e instanceof UpstreamError) || e.status !== 401 || up.auth_type !== "oauth") throw e;
    const fresh = await credential(env, up, conn, true);
    return callUpstream(up.url, fresh.token, method, params, fresh.headers);
  }
}

const toolCache = new Map<string, { at: number; tools: UpstreamTool[] }>();

async function upstreamTools(env: Env, up: UpstreamRow, conn?: ConnectionRow): Promise<UpstreamTool[]> {
  const hit = toolCache.get(up.slug);
  if (hit && Date.now() - hit.at < TOOLS_TTL_MS) return hit.tools;
  const tools: UpstreamTool[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_TOOL_PAGES; page++) {
    const r = await callWithRetry(env, up, conn, "tools/list", cursor ? { cursor } : {});
    tools.push(...((r?.tools ?? []) as UpstreamTool[]));
    cursor = r?.nextCursor;
    if (!cursor) break;
  }
  toolCache.set(up.slug, { at: Date.now(), tools });
  return tools;
}

export function clearToolCache(slug?: string): void {
  if (slug) toolCache.delete(slug);
  else toolCache.clear();
}

/** Everything this key may see: allowed upstreams/accounts, minus blocked tools, minus writes for read-only keys. */
export async function surfaceFor(env: Env, key: ApiKeyRow): Promise<SurfaceTool[]> {
  const perTarget = await Promise.all(
    (await targetsFor(env, key)).map(async (t): Promise<SurfaceTool[]> => {
      let tools: UpstreamTool[];
      try {
        tools = await upstreamTools(env, t.up, t.conns[0]);
      } catch {
        return []; // one broken upstream must not hide the others
      }
      const overrides = parseOverrides(t.up.tool_access_json);
      const labels = labelsOf(t);
      const out: SurfaceTool[] = [];
      for (const tool of tools) {
        const access = classify(tool, overrides);
        if (access === "block" || (key.mode === "read" && access !== "read")) continue;
        out.push({
          slug: t.up.slug,
          upstreamTool: tool.name,
          name: surfaceName(t.up.slug, tool.name),
          description: `[${t.up.slug}] ${tool.description ?? ""}`.trim(),
          inputSchema: withAccount(tool.inputSchema, labels),
          access,
          accounts: labels,
        });
      }
      return out;
    }),
  );
  return perTarget.flat();
}

export interface CallOutcome {
  result: any;
  account: string;
}

/** Returns null when the tool doesn't exist *or* isn't allowed for this key (same answer for both). */
export async function callSurfaceTool(env: Env, key: ApiKeyRow, name: unknown, args: Record<string, any> | undefined): Promise<CallOutcome | null> {
  const parsed = parseSurfaceName(name);
  if (!parsed) return null;
  const t = (await targetsFor(env, key)).find((x) => x.up.slug === parsed.slug);
  if (!t) return null;
  const tool = (await upstreamTools(env, t.up, t.conns[0])).find((x) => x.name === parsed.tool);
  if (!tool) return null;
  const access = classify(tool, parseOverrides(t.up.tool_access_json));
  if (access === "block" || (key.mode === "read" && access !== "read")) return null;

  const labels = labelsOf(t);
  let forwarded = args ?? {};
  let label = labels[0];
  if (labels.length > 1) {
    const { account, ...rest } = forwarded;
    if (!account) throw new Error(`Specify "account": one of ${labels.join(", ")}`);
    if (!labels.includes(String(account))) throw new Error(`Unknown account "${String(account)}"`);
    label = String(account);
    forwarded = rest;
  }
  const conn = t.up.auth_type === "oauth" ? t.conns.find((c) => c.account_label === label) : undefined;
  const result = await callWithRetry(env, t.up, conn, "tools/call", { name: parsed.tool, arguments: forwarded });
  return { result, account: label };
}
