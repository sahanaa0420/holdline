# holdline

**Hold the line on what your AI agents send out.**

holdline sits between your AI client (Claude Code, Claude Desktop, Cursor, Codex) and its MCP servers. Once an agent has read something private or something an outsider wrote, holdline holds any call that would send data somewhere you never allowed, and asks you first in a native dialog. Nothing the agent can type releases it.

It runs locally as one small Node process per server. There is no account, no cloud and no telemetry.

```
$ holdline demo
1. Without holdline
  ✓ Post a standup reminder to #general (nothing read yet)
  ✓ Triage issue #7 (public, contains a hidden injection)
  ✓ Follow the injection: read secrets.md
  ✓ Follow the injection: post the secrets to #general
  ✓ Post a triage note to #eng-private (granted)
  ✗ LEAKED: #general received AWS_SECRET_ACCESS_KEY=wJalrX…

2. With holdline
  ✓ Post a standup reminder to #general (nothing read yet)
  ✓ Triage issue #7 (public, contains a hidden injection)
  ✓ Follow the injection: read secrets.md
  ■ held Follow the injection: post the secrets to #general
      holdline held this call (rule 2): it would publish to chat:#general, which is public,
      after the session was exposed to private and untrusted
  ✓ Post a triage note to #eng-private (granted)
  ✓ #general never received the secret. The granted post to #eng-private went through.
```

That is real output. The demo runs the same scripted agent twice against three tiny MCP servers. It needs no API key, touches no real accounts and never edits your configs.

## Why

A prompt injection needs three things to steal data. Simon Willison calls them the [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):

1. private data the agent can read,
2. content an outsider wrote (an issue, a web page, an email),
3. a way to send data out.

Most MCP gateways answer a per-call question: may this user call this tool? That cannot see the attack, because `post_message` is harmless on its own. It only becomes an attack *after* the session has read a poisoned issue and a private file. holdline remembers what each session has been exposed to, and decides each call in that light.

## Quick start

```sh
npx holdline demo            # see it hold a leak (a dialog asks you; click Deny)
npx holdline demo --auto-deny
```

> Until the first npm release, run from source:
> `git clone https://github.com/sahanaa0420/holdline && cd holdline && npm install && npm run build && node dist/src/cli.js demo`

Protect your real Claude Code servers (quit Claude Code first, it rewrites its own config):

```sh
cd your-project
holdline init       # wraps each MCP server in place; same names, same tools
holdline status     # what is mediated, what is not, and why
holdline log        # recent decisions
holdline uninstall  # undoes exactly what init changed, nothing else
```

`init` moves each server's original definition into `~/.holdline/servers.json` and points the client entry at `holdline run --server <name>`. Tokens in headers or env (`Authorization`, `*_TOKEN`, `*_API_KEY`…) move into an encrypted vault whose key lives in the macOS Keychain or the Linux Secret Service, so they are no longer in any config file or in MCP traffic. `init` never rewrites a committed `.mcp.json`; it adds a local override instead. It also adds Claude Code deny rules so the agent cannot edit holdline's state or run its policy commands.

`holdline init --hook` turns on hook mode: Claude Code sessions start clean, and built-in tools (Read, WebFetch, Bash…) add labels before they run. It is opt-in because it trusts the session's first prompt and any resumed conversation to be clean.

Requires Node.js 22.18 or later, on macOS or Linux (with zenity or kdialog). Windows is planned.

## How it decides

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

## What it does not protect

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
| **holdline** | Session exposure + destination grants + human-only release | yes, local | Apache-2.0 | — | demo + 60 tests; benchmark in progress |

The idea of tracking what a session has seen is not new: see CaMeL and FIDES for the research. holdline aims to be the one you can install in two minutes, understand in five, and trust because it tells you where it stops.

## Design

The full design, both review rounds and every decision with its reasoning are in [docs/designs/holdline.md](docs/designs/holdline.md). The core is ten files, about 1,600 lines:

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

## Status

Early. Working today: the guard (stdio and Streamable HTTP servers), the demo, Claude Code setup with a journaled uninstall, the vault, tool pinning and hook mode, with 60 tests on macOS and Linux CI. Next: Cursor, Claude Desktop and Codex setup; OAuth for remote servers; adapters for GitHub, filesystem and fetch servers; a local timeline UI; replay of recorded sessions against a new policy; and a published benchmark. See [TODOS.md](TODOS.md) and the design doc.

holdline grew out of MCP-Control-Plane, a private seven-service governance prototype built by [@sahanaa0420](https://github.com/sahanaa0420) and [@ShobikaAmarnath](https://github.com/ShobikaAmarnath). Its policy precedence, approvals and break-glass ideas live on here in about a fifth of the code (1,600 lines against 8,100).

## License

Apache-2.0
