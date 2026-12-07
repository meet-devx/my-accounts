import { Hono } from "hono";
import { admin } from "./admin.ts";
import { authenticateKey } from "./auth.ts";
import { handleMcp } from "./mcp.ts";
import { clientMetadata, getUpstream } from "./upstream/oauth.ts";
import type { Env } from "./types.ts";

const app = new Hono<{ Bindings: Env }>();

app.get("/", (c) => c.text("mcp-gateway"));

app.post("/mcp", async (c) => {
  const key = await authenticateKey(c.env, c.req.raw);
  if (!key) return c.json({ error: "unauthorized" }, 401, { "WWW-Authenticate": "Bearer" });
  return handleMcp(c.env, key, c.req.raw);
});

// Stateless server: no server-initiated SSE stream and no sessions to delete.
app.on(["GET", "DELETE"], "/mcp", (c) => c.text("Method not allowed", 405, { Allow: "POST" }));

// CIMD: this URL is my OAuth client_id. Public by design; contains no secrets.
app.get("/.well-known/oauth-client/:file", async (c) => {
  const slug = c.req.param("file").replace(/\.json$/, "");
  if (!(await getUpstream(c.env, slug))) return c.json({ error: "not found" }, 404);
  return c.json(clientMetadata(new URL(c.req.url).origin, slug));
});

app.route("/admin", admin);

app.onError((e, c) => {
  console.error(e instanceof Error ? e.message : "error"); // never log request bodies or tokens
  return c.json({ error: "internal error" }, 500);
});

export default app;
