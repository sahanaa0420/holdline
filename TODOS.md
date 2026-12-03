# TODOS

## Adapters

### Slack adapter (official remote server)

**What:** Labels and destinations for Slack's official remote MCP server (mcp.slack.com).

**Why:** Slack is a common place for agents to post, and it is also an outbound channel. Until this adapter exists, Slack is protected only by host-level grants.

**Context:** Deferred from v0.1 by D3 in the engineering review of docs/designs/holdline.md. The reference `@modelcontextprotocol/server-slack` is archived. The official server needs MCP OAuth, which ships before v0.1. Start in `src/classify.ts` by adding an adapter row matched by remote URL.

**Effort:** M
**Priority:** P2
**Depends on:** MCP OAuth for remote upstreams (Milestone 2)

### Postgres adapter

**What:** Labels and destinations for crystaldba/postgres-mcp (or bytebase/dbhub).

**Why:** Database rows are private data. Without an adapter, results are labeled conservatively and query destinations are host-level only.

**Context:** Deferred from v0.1 by D3. The reference `@modelcontextprotocol/server-postgres` is archived and unmaintained. Match the adapter by package name and version.

**Effort:** M
**Priority:** P3
**Depends on:** None

## Platforms

### Windows support

**What:** Dialogs (PowerShell), DPAPI or Credential Manager for the vault key, and Windows client config paths.

**Why:** Claude Desktop and Cursor have many Windows users.

**Context:** v0.1 supports macOS and Linux only (design Constraints). `dialog.ts`, `vault.ts` and `clients.ts` each need a Windows branch.

**Effort:** L
**Priority:** P3
**Depends on:** v0.1
