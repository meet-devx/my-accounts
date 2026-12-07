import { logCall, underRateLimit } from "./audit.ts";
import { callSurfaceTool, capResult, surfaceFor } from "./surface.ts";
import type { ApiKeyRow, Env } from "./types.ts";

const SERVER_INFO = { name: "mcp-gateway", version: "0.1.0" };
const DEFAULT_PROTOCOL = "2025-03-26";
const MAX_RESULT_CHARS = 60_000;

interface RpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: any;
}

const ok = (id: RpcRequest["id"], result: unknown) => ({ jsonrpc: "2.0", id: id ?? null, result });
const err = (id: RpcRequest["id"], code: number, message: string) => ({
  jsonrpc: "2.0",
  id: id ?? null,
  error: { code, message },
});

async function handleOne(env: Env, key: ApiKeyRow, msg: RpcRequest): Promise<object | null> {
  const isNotification = msg.id === undefined;
  switch (msg.method) {
    case "initialize":
      return ok(msg.id, {
        protocolVersion: msg.params?.protocolVersion ?? DEFAULT_PROTOCOL,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      });
    case "ping":
      return ok(msg.id, {});
    case "tools/list":
      return ok(msg.id, {
        tools: (await surfaceFor(env, key)).map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
      });
    case "tools/call": {
      const name = msg.params?.name;
      if (!(await underRateLimit(env, key.id, key.rate_limit))) {
        return ok(msg.id, { isError: true, content: [{ type: "text", text: "Rate limit exceeded, try again in a minute." }] });
      }
      try {
        const out = await callSurfaceTool(env, key, name, msg.params?.arguments);
        // Same answer for "doesn't exist" and "not allowed for this key".
        if (!out) return err(msg.id, -32602, `Unknown tool: ${String(name)}`);
        await logCall(env, key.id, String(name), !out.result?.isError, out.account);
        return ok(msg.id, capResult(out.result, MAX_RESULT_CHARS));
      } catch (e) {
        await logCall(env, key.id, String(name), false);
        const message = e instanceof Error ? e.message : "Tool failed";
        return ok(msg.id, { isError: true, content: [{ type: "text", text: message }] });
      }
    }
    default:
      if (isNotification || msg.method.startsWith("notifications/")) return null;
      return err(msg.id, -32601, `Method not found: ${msg.method}`);
  }
}

/** Stateless MCP over Streamable HTTP (JSON responses only). */
export async function handleMcp(env: Env, key: ApiKeyRow, req: Request): Promise<Response> {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return Response.json(err(null, -32700, "Parse error"), { status: 400 });
  }
  const batch = Array.isArray(body);
  const messages = (batch ? body : [body]) as RpcRequest[];
  const replies: object[] = [];
  for (const m of messages) {
    if (!m || m.jsonrpc !== "2.0" || typeof m.method !== "string") {
      replies.push(err((m as RpcRequest | undefined)?.id, -32600, "Invalid Request"));
      continue;
    }
    const r = await handleOne(env, key, m);
    if (r) replies.push(r);
  }
  if (replies.length === 0) return new Response(null, { status: 202 });
  return Response.json(batch ? replies : replies[0]);
}
