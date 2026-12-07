// Minimal MCP (Streamable HTTP) client used to talk to upstream servers.

export class UpstreamError extends Error {
  status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.status = status;
  }
}

function headersFor(token: string | null, extra?: Record<string, string>): Record<string, string> {
  return {
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
    "mcp-protocol-version": "2025-06-18",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
    ...extra,
  };
}

/** Pull the JSON-RPC message with the wanted id out of a JSON or SSE body. */
export function parseRpcBody(contentType: string, text: string, id: number): any {
  if (contentType.includes("text/event-stream")) {
    for (const ev of text.split(/\r?\n\r?\n/)) {
      const data = ev
        .split(/\r?\n/)
        .filter((l) => l.startsWith("data:"))
        .map((l) => l.slice(5).trimStart())
        .join("\n");
      if (!data) continue;
      try {
        const msg = JSON.parse(data);
        if (msg.id === id) return msg;
      } catch {
        /* ignore non-JSON events */
      }
    }
    throw new UpstreamError("No response message in event stream");
  }
  const msg = JSON.parse(text);
  return Array.isArray(msg) ? msg.find((m) => m.id === id) : msg;
}

/** One-shot call: initialize → initialized → method. Stateless on our side. */
export async function callUpstream(url: string, token: string | null, method: string, params: unknown, extraHeaders?: Record<string, string>): Promise<any> {
  const post = async (body: unknown, session?: string) => {
    const r = await fetch(url, {
      method: "POST",
      headers: headersFor(token, { ...(extraHeaders ?? {}), ...(session ? { "mcp-session-id": session } : {}) }),
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(25_000),
    });
    return r;
  };

  const init = await post({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "mcp-gateway", version: "0.1" } },
  });
  if (init.status === 401 || init.status === 403) throw new UpstreamError(`Upstream rejected the credential (${init.status})`, init.status);
  if (!init.ok) throw new UpstreamError(`Upstream initialize failed (${init.status})`, init.status);
  const session = init.headers.get("mcp-session-id") ?? undefined;
  await init.text();
  await post({ jsonrpc: "2.0", method: "notifications/initialized" }, session).then((r) => r.text());

  const res = await post({ jsonrpc: "2.0", id: 2, method, params }, session);
  if (res.status === 401 || res.status === 403) throw new UpstreamError(`Upstream rejected the credential (${res.status})`, res.status);
  if (!res.ok) throw new UpstreamError(`Upstream ${method} failed (${res.status})`, res.status);
  const msg = parseRpcBody(res.headers.get("content-type") ?? "", await res.text(), 2);
  if (!msg) throw new UpstreamError("Empty upstream response");
  if (msg.error) throw new UpstreamError(`Upstream error: ${msg.error.message ?? "unknown"}`);
  return msg.result;
}
