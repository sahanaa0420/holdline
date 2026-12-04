# How holdline works

This is the long version. The [README](../README.md) has the short one.

## The problem it solves

A prompt injection needs three things to steal data. Simon Willison calls them the [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/): private data the agent can read, content an outsider wrote (an issue, a web page, an email), and a way to send data out.

Most MCP gateways decide one call at a time: may this user call this tool? That check cannot see the attack, because posting a message is harmless on its own. It only becomes an attack after the session has read a poisoned issue and a private file. holdline remembers what each session has been exposed to and decides every call in that light.

## The six rules

Every result an MCP server returns adds labels to the session: `private`, `untrusted`, or both. Labels only ever grow. Every call is resolved into the set of parties its arguments can reach: the upstream host, URLs, email recipients, channels, file paths. Then the first matching rule wins:

| # | Rule | Result |
|---|---|---|
| 1 | Writes to holdline's own state, a quarantined tool, or an explicit `deny` entry | **deny** (no dialog can override) |
| 2 | Session saw `private` data and a destination is **public** | **hold**, even inside your grant |
| 3 | Session saw `untrusted` content and the call is **destructive** | **hold**, even inside your grant |
| 4 | Every destination is inside your grant | allow |
| 5 | Session is exposed and any destination is outside your grant | **hold** |
| 6 | Nothing read yet | allow |

A held call opens a native dialog that shows the exact call, where it would go, what the session has read and which rule fired. You can deny it, allow it once, allow that destination for the rest of the conversation, or always allow it for the project. Allowing never clears what the session has seen.

Your grant starts small: the current project's files and servers you mark `local-only`. Grow it by clicking **Always allow**, or by editing `~/.holdline/policy/` and running `holdline policy confirm`. A policy file edited on disk has no effect until a person confirms it in a dialog. An agent with file access cannot widen its own grant by writing YAML.

A local HTTP server runs in its own directory, which holdline cannot see, so relative paths sent to it are held until its profile says where it runs (`cwd: /abs/path`) or that its paths are scoped by the app itself (`app_paths: true`, for example a notes vault):

```yaml
servers:
  notes: { local: true, app_paths: true }
```

Tool definitions are pinned on first sight. If a server quietly changes a tool's description or schema (a "rug pull"), that tool is quarantined until you run `holdline pins review`.

## Setup details

`holdline init` moves each server's original definition into `~/.holdline/servers.json` and points the client entry at `holdline run --server <name>`, so tool names stay the same. Tokens in headers or env (`Authorization`, `*_TOKEN`, `*_API_KEY`…) move into an encrypted vault whose key lives in the macOS Keychain or the Linux Secret Service. A committed `.mcp.json` is never rewritten: servers you already approved in Claude Code get a local override, and unapproved ones are left alone and listed. `init` also adds Claude Code deny rules so the agent cannot edit holdline's state or run its policy commands. `holdline uninstall` undoes exactly what `init` changed.

`holdline init --hook` turns on hook mode: Claude Code sessions start clean, and built-in tools (Read, WebFetch, Bash…) add labels before they run. It is opt-in because it trusts the session's first prompt and any resumed conversation to be clean.

## Every limit, in full

These limits are part of the design. They are not fine print.

- holdline mediates only MCP traffic that passes through it. A client's built-in tools (file reads, web fetch, shell), browsers, direct network calls and an MCP server's own outbound traffic are not mediated. Because of that, **every session starts as if it had already seen private and untrusted content.** In practice your grant, not the session's history, decides most coding-agent calls.
- Exposure is based on the order of tool results and calls, not on tracing data through the model. holdline does not claim to know that a sentence came from a secret file. It only knows the session read one.
- A same-user agent with unrestricted shell access and OS automation rights can tamper with local state or drive dialogs. holdline's deny rules and your client's own sandbox reduce this. Run agents sandboxed. (`holdline status` warns when Claude Code's sandbox is off.)
- A server you mark `local-only` is trusted not to send data off the machine itself.
- Vault tokens are protected from configs and MCP traffic, not from a same-user shell.
- Hook mode trusts the hook to run, and trusts the session's first prompt and any resumed conversation to be clean.
- On servers without an adapter, a destructive tool is recognised by its `destructiveHint` annotation or a destructive-looking name (delete, drop, wipe, reset…). A destructive tool with a bland name on a granted host is not held.
- Servers that `holdline status` lists as not mediated are not protected. These include plugin-provided servers, legacy SSE servers (planned) and, in Claude Desktop, account connectors and extensions.

## Compared with other tools

Checked on 2026-12-03. Corrections are welcome.

| Project | Approach | Runtime | License | Last push | Published evidence |
|---|---|---|---|---|---|
| [invariantlabs-ai/invariant](https://github.com/invariantlabs-ai/invariant) | History-aware guardrail rules over agent traces | via its gateway | Apache-2.0 | 2026-01-12 | none found |
| [invariant-gateway](https://github.com/invariantlabs-ai/invariant-gateway) | MCP gateway for those rules; needs a hosted Explorer API key | yes | Apache-2.0 | 2025-11-06 | none found |
| [snyk/agent-scan](https://github.com/snyk/agent-scan) | Static scan of agent configs, incl. toxic-flow analysis | no (scanner) | Apache-2.0 | 2026-12-02 | n/a |
| [LLMFirewall](https://github.com/mansoor-mamnoon/LLMFirewall) | stdio MCP proxy with per-session taint | yes | MIT | 2026-05-16 | none found |
| [Peira MCP Security Proxy](https://github.com/Peira-Systems/MCP-Security-Proxy) | Session taint with approvals | yes | Commons Clause | 2026-10-06 | none found |
| [SECBLOK/belay](https://github.com/SECBLOK/belay) | Hook and proxy blocking of risky commands and secret leaks | yes | AGPL-3.0 | 2026-12-01 | none found |
| [agentgateway](https://github.com/agentgateway/agentgateway) | General MCP/A2A gateway with RBAC (not session-aware) | yes | Apache-2.0 | 2026-12-01 | n/a |
| **holdline** | Session exposure + destination grants + human-only release | yes, local | Apache-2.0 | — | demo + 71 tests; benchmark in progress |

The idea of tracking what a session has seen is not new: see CaMeL and FIDES for the research. holdline aims to be the one you can install in two minutes, understand in five, and trust because it tells you where it stops.

## Code map

The full design, both review rounds and every decision with its reasoning are in [docs/designs/holdline.md](designs/holdline.md). The core is ten files, about 1,600 lines:

| File | Owns |
|---|---|
| `src/relay.ts` | Raw JSON-RPC relay. Steps in only on `tools/call`, `resources/read`, `prompts/get`, `completion/complete` and server-initiated sampling; everything else passes through untouched |
| `src/decide.ts` | The six rules, pure |
| `src/classify.ts` | Destinations, effects and result labels |
| `src/store.ts` | All persisted state (node:sqlite, shared by every holdline process) |
| `src/policy.ts` | Grants, server profiles, roots, confirmed policy snapshots |
| `src/dialog.ts` | Native dialogs: the only release path |
| `src/clients.ts` | Journaled client config edits |
| `src/vault.ts` | AES-256-GCM secrets, key in the OS keychain |
| `src/hook.ts` | Opt-in hook mode for Claude Code |
| `src/cli.ts` | Commands |

Run the tests with `npm test`.

The full design, both review rounds and every decision with its reasoning are in [designs/holdline.md](designs/holdline.md).
