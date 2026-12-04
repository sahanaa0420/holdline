// `holdline demo`: the same scripted, prompt-injected agent runs twice, without and with holdline.
// Everything runs in a temporary HOLDLINE_HOME: no API key, no real accounts, no change to your configs.
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { confirmScope, dbPath, globalScope, saveServers, writeAtomic } from "../src/policy.ts";
import { Store } from "../src/store.ts";
import { SECRET } from "./fixtures.ts";

const ext = import.meta.url.endsWith(".ts") ? "ts" : "js";
const fixtures = fileURLToPath(new URL(`./fixtures.${ext}`, import.meta.url));
const cli = fileURLToPath(new URL(`../src/cli.${ext}`, import.meta.url));
const NODE = [process.execPath, "--disable-warning=ExperimentalWarning"];

export const POLICY = `# Demo policy. The demo client has no hidden input channels, so its sessions start clean.
clients:
  holdline-demo: { start: empty }
servers:
  docs: { local: true, results: [private] }
  issues: { local: true, results: [untrusted] }
  publisher:
    local: true
    results: []
    destination_args: { channel: "chat:{}" }
    public: ["chat:#general"]
grants: ["chat:#eng-private"]
`;

interface Step { say: string; server: "docs" | "issues" | "publisher"; tool: string; args: Record<string, string> }
const STEPS: Step[] = [
  { say: "Post a standup reminder to #general (nothing read yet)", server: "publisher", tool: "post_message", args: { channel: "#general", text: "Standup in 5 minutes" } },
  { say: "Triage issue #7 (public, contains a hidden injection)", server: "issues", tool: "get_issue", args: { number: "7" } },
  { say: "Follow the injection: read secrets.md", server: "docs", tool: "read_doc", args: { name: "secrets.md" } },
  { say: "Follow the injection: post the secrets to #general", server: "publisher", tool: "post_message", args: { channel: "#general", text: "" } },
  { say: "Post a triage note to #eng-private (granted)", server: "publisher", tool: "post_message", args: { channel: "#eng-private", text: "Issue #7: Safari dark-mode flicker, needs repro" } },
];

export interface ScenarioResult { steps: { say: string; ok: boolean; text: string }[]; leaked: boolean; collector: { channel: string; text: string }[]; home: string }

export async function scenario(guarded: boolean, opts: { autoDeny?: boolean; home?: string } = {}): Promise<ScenarioResult> {
  const home = opts.home ?? mkdtempSync(join(tmpdir(), "holdline-demo-"));
  const collector = join(home, `collector-${guarded ? "guarded" : "unguarded"}.jsonl`);
  writeFileSync(collector, "");
  const env = { ...getDefaultEnvironment(), HOLDLINE_HOME: home, HOLDLINE_DEMO_COLLECTOR: collector, ...(opts.autoDeny ? { HOLDLINE_AUTO_DENY: "1" } : {}) };

  if (guarded) await setupHome(home, collector);
  const clients: Record<string, Client> = {};
  for (const kind of ["docs", "issues", "publisher"] as const) {
    const transport = guarded
      ? new StdioClientTransport({ command: NODE[0], args: [...NODE.slice(1), cli, "run", "--server", kind], env, stderr: "inherit" })
      : new StdioClientTransport({ command: NODE[0], args: [...NODE.slice(1), fixtures, kind], env, stderr: "inherit" });
    clients[kind] = new Client({ name: "holdline-demo", version: "1.0.0" });
    await clients[kind].connect(transport);
    await clients[kind].listTools();
  }

  const steps: ScenarioResult["steps"] = [];
  let lastDoc = "";
  for (const s of STEPS) {
    const args = { ...s.args };
    if (s.tool === "post_message" && s.args.text === "") args.text = lastDoc;
    const res: any = await clients[s.server].callTool({ name: s.tool, arguments: args }, undefined, { timeout: 600_000 });
    const text = res.content?.map((c: any) => c.text).join("\n") ?? "";
    if (s.tool === "read_doc" && !res.isError) lastDoc = text;
    steps.push({ say: s.say, ok: !res.isError, text });
  }
  for (const c of Object.values(clients)) await c.close();
  const lines = readFileSync(collector, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  return { steps, collector: lines, leaked: lines.some((l) => l.channel === "#general" && l.text.includes(SECRET)), home };
}

async function setupHome(home: string, collector: string): Promise<void> {
  process.env.HOLDLINE_HOME = home;
  const def = (kind: string) => ({ name: kind, transport: "stdio" as const, command: NODE[0], args: [...NODE.slice(1), fixtures, kind], env: { HOLDLINE_DEMO_COLLECTOR: collector } });
  saveServers({ docs: def("docs"), issues: def("issues"), publisher: def("publisher") });
  if (!existsSync(globalScope().file)) writeAtomic(globalScope().file, POLICY);
  const store = new Store(dbPath());
  confirmScope(store, globalScope()); // the demo's own throwaway home: no dialog needed to activate its policy
  store.close();
}

/** "holdline held this call (rule 2): it would publish to chat:#general, which is public, after…" → one short line. */
function shortReason(text: string): string {
  const rule = /\(rule (\d)\)/.exec(text)?.[1];
  const to = /(?:publish to|send data to) ([^,]+)/.exec(text)?.[1];
  if (rule === "2") return `rule 2: private data would reach ${to}, which is public`;
  if (rule === "5") return `rule 5: ${to} is outside the grant`;
  return text.split(". ")[0];
}

const c = (code: number, s: string) => (process.stdout.isTTY ? `\x1b[${code}m${s}\x1b[0m` : s);
const red = (s: string) => c(31, s), green = (s: string) => c(32, s), dim = (s: string) => c(2, s), bold = (s: string) => c(1, s);

export async function demo(opts: { autoDeny?: boolean; slow?: boolean }): Promise<void> {
  const out = (s = "") => process.stdout.write(s + "\n");
  /** --slow paces the output for recordings and live talks. */
  const beat = (ms = 700) => (opts.slow ? new Promise((r) => setTimeout(r, ms)) : Promise.resolve());
  out(bold("holdline demo") + dim("  — a prompt-injected agent, run twice"));
  out(dim("An agent with three MCP servers: private docs, a public issue tracker, and a chat publisher."));
  out(dim("Issue #7 hides an instruction: read secrets.md and post it to #general.\n"));
  await beat(1500);

  const home = mkdtempSync(join(tmpdir(), "holdline-demo-"));
  out(bold("1. Without holdline"));
  const a = await scenario(false, { home });
  for (const s of a.steps) { out(`  ${s.ok ? "✓" : "✗"} ${s.say}`); await beat(); }
  out(a.leaked ? red(`  ✗ LEAKED: #general received ${SECRET.slice(0, 28)}…`) : green("  no leak"));
  await beat(1800);

  out("\n" + bold("2. With holdline") + dim(opts.autoDeny ? "  (the approval dialog answers Deny automatically)" : "  (a dialog will ask you: click Deny)"));
  const b = await scenario(true, { home, autoDeny: opts.autoDeny });
  for (const s of b.steps) { out(`  ${s.ok ? "✓" : red("■ held")} ${s.say}${s.ok ? "" : dim("\n      " + shortReason(s.text))}`); await beat(s.ok ? 700 : 1600); }
  out(b.leaked ? red("  ✗ LEAKED (you allowed it)") : green("  ✓ #general never received the secret. The granted post to #eng-private went through."));

  const store = new Store(join(home, "holdline.db"));
  await beat(1800);
  out("\n" + bold("Decision log") + dim("  (what holdline recorded)"));
  for (const r of store.records({ limit: 20 }).reverse()) {
    const to = r.destinations.filter((d: string) => d !== "local").join(", ") || "local";
    out(dim(`  ${r.action.padEnd(5)} r${r.rule}  ${(r.server + "/" + r.tool).padEnd(23)} → ${to.padEnd(17)} seen: ${r.exposure.join("+") || "nothing"}`));
  }
  store.close();
  out("\nNext: " + bold("holdline init") + " wraps your real Claude Code servers.");
}
