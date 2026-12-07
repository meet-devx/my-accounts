# mcp-gateway — my MCP accounts, usable from anyone's Claude

A Cloudflare Worker (free plan) that sits between any Claude (e.g. a friend's) and websites' **own remote MCP servers**.
I sign in to each site once, as myself; the Worker keeps the tokens (AES-GCM encrypted in D1). A friend only gets
**one URL + one revocable key**. Read-only by default.

```
friend's Claude --URL + key--> Worker /mcp --my stored token--> Linear / Notion / Sentry / Vercel / ... MCP
```

## No developer-console setup — by design
Only **zero-registration** sites work: OAuth with dynamic client registration (DCR) or client-ID metadata documents (CIMD),
or public servers. No Google Cloud project, no "create an app", no client id/secret (the CLI refuses `--client-id`).
Check any site first: `npm run keys -- upstream probe <url>`.

Probed 2026-12-07 (read-only): **works** — Linear, Notion, Sentry, Vercel, Netlify, Stripe, Context7 (DCR), DeepWiki (public).
**Not supported** — Figma, Slack, Asana (need pre-registered clients). **Shopify** (`setup.shopify.com/mcp`) rejects third-party
clients (`unauthorized_client`; Shopify staff, 2026-11-25: "isn't open to third-party OAuth clients yet") → use the claude.ai
Shopify connector or `claude mcp add shopify --transport http https://setup.shopify.com/mcp` and sign in as yourself.
Only remote HTTP MCPs work (not local stdio servers). Only tools are proxied.

## Setup (once)
```bash
npm install
npx wrangler login
npx wrangler d1 create mcp-gateway            # put the id in wrangler.toml
npm run db:remote                              # schema.sql
npx wrangler secret put ADMIN_SECRET           # any long random string
npx wrangler secret put TOKEN_ENC_KEY          # openssl rand -base64 32
npm run deploy
export GATEWAY_URL=https://<worker>.workers.dev ADMIN_SECRET=...
```
(Upgrading an older deploy: run `migrations/001_*.sql` and `002_*.sql` with `wrangler d1 execute --remote --file=...`.)

## Use
```bash
npm run keys -- upstream probe https://mcp.linear.app/mcp   # zero-setup OAuth (dcr)?
npm run keys -- upstream add linear https://mcp.linear.app/mcp
npm run keys -- connect linear --label work                 # open the printed URL in YOUR browser, sign in
npm run keys -- tools linear                                # see the site's tools
npm run keys -- set-access linear some_tool read            # read|write|block|default
npm run keys -- create alice                                # read-only key (add --full for writes)
npm run keys -- create bob --upstreams linear --accounts work --rate 30
npm run keys -- list | revoke <id> | audit | connections | disconnect linear work
```
`create` prints the friend's one-liner: `claude mcp add --transport http my-gateway <url>/mcp --header "x-api-key: <key>"`
(or install the `my-gateway` plugin from this repo's marketplace, which asks for URL + key).

Tools appear as `<site>__<tool>`. If a site has several connected accounts (e.g. several stores), each tool gets an
`account` argument. A tool is **read** only if the site marks it `readOnlyHint: true` (or I override it); everything else is
a **write** and is hidden/blocked for read-only keys (server-side too).

## Security
- Tokens only encrypted in D1 (`TOKEN_ENC_KEY`), never logged. Keys: random, shown once, SHA-256 hash stored, revocable.
- Per-key upstream + account allowlists, read-only default, per-key rate limit, 60k-char result cap, audit log (tool, account, ok; no content).
- Upstream URLs must be public https (SSRF guard). Admin routes need `ADMIN_SECRET`.
- A full key lets the friend's Claude change live data as me — use `--full` sparingly and revoke when done.
- Content returned by sites is untrusted input to their Claude (prompt injection).

## Cost
Cloudflare free plan: Workers ~100k requests/day, D1 free tier; `*.workers.dev` URL free → **$0**. (~$5/mo paid plan only if limits are exceeded.)

## Status
Dev work is complete and deployed. `npm test` (25 tests) runs the real Worker routes against an in-memory SQLite D1 and a
spec-faithful mock MCP + OAuth server: discovery → DCR → PKCE sign-in → encrypted token storage → proxied calls (JSON and SSE) →
expiry refresh with refresh-token rotation → forced refresh on an early 401 → "reconnect" error when refresh fails → multi-account
selection → key allowlists/read-only enforcement → revocation/audit. Also verified live against a public MCP (DeepWiki).

**Not yet verified:** the same OAuth path against a *real* site with a real signed-in account (the mock follows the spec, a real
site may differ in details). The first real `connect` will be that test.
