export {};
// CLI for the gateway admin API.
//   GATEWAY_URL=https://<worker>.workers.dev ADMIN_SECRET=... npm run keys -- <command>
// Run with no command for the list of commands.

const base = (process.env.GATEWAY_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const secret = process.env.ADMIN_SECRET;
if (!secret) {
  console.error("Set ADMIN_SECRET in the environment.");
  process.exit(1);
}

async function call(method: string, path: string, body?: unknown) {
  const res = await fetch(`${base}/admin${path}`, {
    method,
    headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data: unknown = text;
  try {
    data = JSON.parse(text);
  } catch {}
  if (!res.ok) {
    console.error(`HTTP ${res.status}:`, data);
    process.exit(1);
  }
  return data as any;
}

const [cmd, ...rest] = process.argv.slice(2);
const sub = cmd === "upstream" ? rest.shift() : undefined;
const flag = (name: string) => {
  const i = rest.indexOf(name);
  return i >= 0 ? rest[i + 1] : undefined;
};
const positional = rest.filter((a: string, i: number) => !a.startsWith("--") && !(i > 0 && rest[i - 1].startsWith("--") && rest[i - 1] !== "--read-only"));
const csv = (v?: string) => v?.split(",").map((s) => s.trim()).filter(Boolean);

if (rest.includes("--client-id") || rest.includes("--client-secret")) {
  console.error("Not supported by design: this gateway never uses pre-registered OAuth clients (no developer-console setup).");
  process.exit(1);
}

switch (cmd === "upstream" ? `upstream ${sub}` : cmd) {
  case "upstream probe": {
    const d = await call("POST", "/upstreams/probe", { url: positional[0] });
    const verdict = d.auth === "none" ? "public (no login needed)" : d.registration === "dcr" || d.registration === "cimd" ? `zero-setup OAuth (${d.registration})` : "NOT SUPPORTED — needs a pre-registered client";
    console.log(`${positional[0]}\n  auth: ${d.auth}\n  verdict: ${verdict}`);
    for (const n of d.notes ?? []) console.log(`  note: ${n}`);
    break;
  }
  case "upstream add": {
    const [slug, url] = positional;
    if (!slug || !url) throw new Error("usage: upstream add <slug> <url> [--header NAME --secret VALUE]");
    console.log(await call("POST", "/upstreams", { slug, url, header_name: flag("--header"), secret: flag("--secret") }));
    break;
  }
  case "upstream list":
    console.table(await call("GET", "/upstreams"));
    break;
  case "upstream remove":
    console.log(await call("DELETE", `/upstreams/${positional[0]}`));
    break;
  case "connect": {
    const slug = positional[0];
    if (!slug) throw new Error("usage: connect <slug> [--label name] [--scope \"a b\"]");
    const r = await call("POST", "/connect", { slug, label: flag("--label") ?? "default", scope: flag("--scope") });
    console.log(`Registration: ${r.registration}\n\nOpen this URL in YOUR browser and sign in as yourself:\n${r.url}`);
    break;
  }
  case "disconnect":
    console.log(await call("DELETE", `/connections/${positional[0]}/${positional[1] ?? "default"}`));
    break;
  case "connections":
    console.table(await call("GET", "/connections"));
    break;
  case "tools": {
    const r = await call("POST", `/upstreams/${positional[0]}/rpc`, { method: "tools/list", account: flag("--account") });
    console.table((r.tools ?? []).map((t: any) => ({ name: t.name, readOnly: t.annotations?.readOnlyHint ?? "unknown" })));
    break;
  }
  case "set-access": {
    const [slug, tool, access] = positional;
    if (!slug || !tool || !access) throw new Error("usage: set-access <slug> <tool> read|write|block|default");
    console.log(await call("PUT", `/upstreams/${slug}/access`, { tool, access }));
    break;
  }
  case "create": {
    const name = positional[0];
    if (!name) throw new Error("usage: create <name> [--full] [--upstreams a,b] [--accounts x,y] [--rate N]");
    const r = await call("POST", "/keys", {
      name,
      mode: rest.includes("--full") ? "full" : "read",
      providers: csv(flag("--upstreams")),
      accounts: csv(flag("--accounts")),
      rate_limit: flag("--rate") ? Number(flag("--rate")) : undefined,
    });
    console.log(`Key #${r.id} (${r.name}, mode=${r.mode}, upstreams=${r.providers.join(",")}, accounts=${r.accounts.join(",")})`);
    console.log("\nShown once — copy it now:\n");
    console.log(r.key);
    console.log(`\nFriend setup (one command):\n  claude mcp add --transport http my-gateway ${base}/mcp --header "x-api-key: ${r.key}"`);
    break;
  }
  case "list":
    console.table(await call("GET", "/keys"));
    break;
  case "revoke":
    console.log(await call("DELETE", `/keys/${positional[0]}`));
    break;
  case "audit":
    console.table(await call("GET", `/audit?limit=${positional[0] ?? 50}`));
    break;
  default:
    console.log(`commands:
  upstream probe <url>                    read-only check: does this site work without any app registration?
  upstream add <slug> <url> [--header NAME --secret VALUE]
  upstream list | upstream remove <slug>
  connect <slug> [--label name]           sign in as yourself (prints a URL for your browser)
  connections | disconnect <slug> [label]
  tools <slug> [--account label]          list the site's tools (admin test)
  set-access <slug> <tool> read|write|block|default
  create <name> [--full] [--upstreams a,b] [--accounts x,y] [--rate N]   (read-only unless --full)
  list | revoke <id> | audit [limit]`);
}
