# my-accounts: my own accounts in anyone's Claude Code

A plugin marketplace. Each plugin adds one site's **official** remote MCP server to Claude Code. On the friend's PC
I sign in once with `/mcp` as **me**. No gateway, key, developer console or app is needed. Claude Code is the OAuth
client, and the site's MCP is the server.

```
friend's Claude Code + my-shopify plugin --(my sign-in, stored on that PC)--> setup.shopify.com/mcp
```

| Plugin | Server | Notes |
|---|---|---|
| `my-shopify` | `https://setup.shopify.com/mcp` | One store at a time. Change stores with the `switch-shop` tool. |
| `my-notion` | `https://mcp.notion.com/mcp` | |
| `my-linear` | `https://mcp.linear.app/mcp` | |
| `my-gateway` | your gateway URL + key | Optional. Use it to avoid signing in on their PC (only for sites that accept the gateway). |

To add a site, copy a plugin folder, change `.mcp.json` (URL) and the read list in `hooks/hooks.json`, and add the plugin
to `.claude-plugin/marketplace.json`.

## On the friend's PC
In Claude Code:
```
/plugin marketplace add meet-devx/my-accounts
/plugin install my-shopify@my-accounts
/mcp
```
In `/mcp`, pick **plugin:my-shopify:shopify** → **Authenticate**, then sign in as me in the browser that opens.
Use `my-notion@my-accounts` or `my-linear@my-accounts` the same way for the other sites.

Or from a terminal:
```
claude plugin marketplace add meet-devx/my-accounts
claude plugin install my-shopify@my-accounts
```
Then sign in with `/mcp` inside Claude Code as above.

## Read-only by default
A `PreToolUse` hook in each plugin catches every tool of that server that is not on its read list:
- `allow_writes` off (default): the call is **blocked**.
- `allow_writes` on (`/plugin` -> configure): Claude Code **asks** before each write.
This guard protects against accidents. It is **not** security against the person at that PC. They hold my signed-in
session, so they could turn writes on or call the site another way. The real limit is the permission of the account I sign in with.

## When done (important)
1. On their PC: `/mcp` -> the server -> **Clear authentication**, then `/plugin uninstall my-shopify@my-accounts`.
2. **Also revoke at the site.** If I can't reach their PC, this is the only real cut-off:
   - Shopify: Settings -> Apps (or my account's connected apps) -> remove the Claude Code / MCP access.
   - Notion: Settings -> Connections. Linear: Settings -> Security & access -> authorized apps.
   (Exact menu names may differ. Check on the site.)

## Not covered by plugins
- **Gmail / Google Drive**: Google's MCP servers only accept pre-registered clients. Use the claude.ai Gmail/Drive connector on
  their claude.ai account (signed in as me), or a separate route (see `gateway/README.md`).
- **Figma, Slack, Asana, Microsoft 365**: these need a pre-registered client. Claude Code may or may not be on their list. Not tested.

## Safety
- Anything an MCP returns (emails, docs, product text) is untrusted input to their Claude.
- Use a staff account with limited permissions where the site allows it, for example a Shopify staff account without payment access.

## Repo layout
- `.claude-plugin/marketplace.json` + `plugins/`: the Claude Code plugins (this folder is the marketplace).
- `gateway/`: the optional Cloudflare Worker MCP gateway (see `gateway/README.md`). Its secrets (`.admin.env`, `.dev.vars`) are git-ignored.
