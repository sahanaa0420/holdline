#!/usr/bin/env -S node --disable-warning=ExperimentalWarning
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { claudeCodeStatus, claudeRunning, claudeSandboxOn, initClaudeCode, installHook, uninstall } from "./clients.ts";
import { clientPid, onHook } from "./hook.ts";
import { listSecrets, removeSecret, resolveServerSecrets, setSecret } from "./vault.ts";
import { autoDeny, detect, osDialog, type DialogFn } from "./dialog.ts";
import { confirmScope, expandVars, sha, dbPath, globalScope, holdlineHome, loadServers, projectScope, readScope, validRoot, type ServerDef } from "./policy.ts";
import { runRelay } from "./relay.ts";
import { Store } from "./store.ts";

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = [resolve(here, ".."), resolve(here, "../..")].find((d) => { try { return JSON.parse(readFileSync(join(d, "package.json"), "utf8")).name === "holdline"; } catch { return false; } })!;
const VERSION = JSON.parse(readFileSync(join(pkgRoot, "package.json"), "utf8")).version;

const [cmd, ...rest] = process.argv.slice(2);
const flag = (name: string) => rest.includes(`--${name}`);
const opt = (name: string) => { const i = rest.indexOf(`--${name}`); return i >= 0 ? rest[i + 1] : undefined; };
const out = (s = ""): void => void process.stdout.write(s + "\n");

/**
 * The CLI path wrapped client entries run. A source checkout runs in place. An npm or npx install is copied once to
 * ~/.holdline/bin/<version>/, so the npx cache can be cleared and an upgrade never changes the guard underneath a
 * running client. Upgrade with: holdline uninstall && npx holdline@latest init
 */
function pinnedCli(): string {
  const here = fileURLToPath(import.meta.url);
  if (existsSync(join(pkgRoot, ".git"))) return here;
  const dir = join(holdlineHome(), "bin", VERSION);
  const target = join(dir, "node_modules", "holdline", "dist", "src", "cli.js");
  if (!existsSync(target)) {
    out(`Installing a pinned copy of holdline ${VERSION} in ${dir} …`);
    execFileSync("npm", ["install", "--prefix", dir, "--omit=dev", "--no-audit", "--no-fund", "--loglevel=error", `holdline@${VERSION}`], { stdio: "inherit" });
  }
  return target;
}

async function confirm(dialog: DialogFn, message: string, yes: string): Promise<boolean> {
  return (await dialog({ title: "holdline", message, choices: ["Cancel", yes], timeoutSec: 120 })) === yes;
}

function upstreamTransport(def: ServerDef): Transport {
  if (def.transport === "stdio") {
    // The client gave holdline its full environment; the server gets the same (AWS_PROFILE, HTTPS_PROXY…) plus its own.
    const env = Object.fromEntries(Object.entries({ ...process.env, ...(def.env ?? {}) }).filter(([, v]) => v !== undefined)) as Record<string, string>;
    return new StdioClientTransport({ command: def.command, args: def.args ?? [], env, cwd: def.cwd, stderr: "inherit" });
  }
  return new StreamableHTTPClientTransport(new URL(def.url), { requestInit: { headers: def.headers ?? {} } });
}


async function main(): Promise<void> {
  switch (cmd) {
    case "run": {
      const name = opt("server");
      const raw = name ? loadServers()[name] : undefined;
      if (!raw) { process.stderr.write(`holdline: unknown server "${name}". Run: holdline status\n`); process.exit(2); }
      let def: ServerDef;
      // The unique key (not the display name) names the server everywhere: profiles, pins, grants, dialogs.
      try { def = { ...expandVars(resolveServerSecrets(raw, name!)), name: name! }; } catch (e) { process.stderr.write(`holdline: ${(e as Error).message}\n`); process.exit(2); }
      const store = new Store(dbPath());
      store.prune();
      const d = detect();
      const auto = process.env.HOLDLINE_AUTO_DENY === "1"; // can only deny: used by `demo --auto-deny` and CI
      if (!d.ok && !auto) process.stderr.write(`holdline: approval dialogs unavailable (${d.reason}); held calls will be denied.\n`);
      await runRelay({
        server: def, front: new StdioServerTransport(), upstream: upstreamTransport(def), store,
        dialog: auto ? autoDeny : d.ok ? osDialog : async () => null, clientPid: clientPid(), cwd: process.cwd(),
        log: process.env.HOLDLINE_DEBUG ? (m) => process.stderr.write(`holdline[${def.name}]: ${m}\n`) : undefined,
      });
      return;
    }
    case "demo": {
      const { demo } = await import("../demo/demo.ts");
      await demo({ autoDeny: flag("auto-deny"), slow: flag("slow") });
      return;
    }
    case "init": {
      if (claudeRunning() && !flag("force")) {
        out("Claude Code is running. Quit it first so it does not overwrite the config, or pass --force.");
        process.exit(1);
      }
      const cli = pinnedCli();
      const report = initClaudeCode({ cli, project: opt("project") ?? (validRoot(process.cwd()) || undefined) });
      out(`Wrapped ${report.wrapped.length} server(s): ${report.wrapped.join(", ") || "none"}`);
      for (const s of report.skipped) out(`  not mediated: ${s.name} — ${s.why}`);
      if (report.denyRules.length) out(`Added Claude Code deny rules: ${report.denyRules.join(", ")}`);
      if (report.vaulted.length) out(`Moved ${report.vaulted.length} secret(s) into the vault: ${report.vaulted.join(", ")}`);
      if (flag("hook")) {
        installHook(cli);
        out("Hook mode on: Claude Code sessions start clean and built-in tools add labels.");
        out("Hook mode trusts the session's first prompt and any resumed conversation to be clean; content already in the model's context when the session starts is not seen.");
      }
      out("Plugin-provided and managed servers are not mediated. Run `holdline status` any time.");
      const dd = detect();
      if (!dd.ok) out(`Warning: approval dialogs unavailable (${dd.reason}). Held calls will be denied.`);
      return;
    }
    case "hook": {
      // Called by Claude Code hooks. Never blocks the user's tool: a failure only means fewer labels (see README).
      try {
        const payload = JSON.parse(readFileSync(0, "utf8") || "{}");
        onHook(new Store(dbPath()), rest[0] === "session-start" ? "session-start" : "pre-tool", payload, clientPid());
      } catch (e) { process.stderr.write(`holdline hook: ${(e as Error).message}\n`); }
      return;
    }
    case "vault": {
      if (rest[0] === "set" && rest[1]) { setSecret(rest[1], readFileSync(0, "utf8").replace(/\r?\n$/, "")); return out(`Stored ${rest[1]}.`); }
      if (rest[0] === "rm" && rest[1]) return out(removeSecret(rest[1]) ? `Removed ${rest[1]}.` : `No secret named ${rest[1]}.`);
      for (const n of listSecrets()) out(n);
      return;
    }
    case "uninstall": {
      const r = uninstall();
      out(`Restored ${r.restored.length} entr${r.restored.length === 1 ? "y" : "ies"}.`);
      for (const c of r.conflicts) out(`  changed since init, left alone: ${c}`);
      return;
    }
    case "status": {
      const store = new Store(dbPath());
      const root = validRoot(opt("project") ?? process.cwd());
      out(`holdline ${VERSION}  home=${holdlineHome()}`);
      const d = detect();
      out(`Dialogs: ${d.ok ? `ok (${d.tool})` : `UNAVAILABLE — ${d.reason}; held calls are denied`}`);
      out(`Project root: ${root || "(none: no file grant)"}`);
      for (const s of [globalScope(), ...(root ? [projectScope(root)] : [])]) {
        const st = readScope(store, s);
        if (st.pending) out(`Policy ${s.id}: CHANGED ON DISK, not active until confirmed: holdline policy confirm${s.id === "global" ? " --global" : ""}`);
      }
      const q = store.quarantined();
      for (const p of q) out(`Quarantined: ${p.server}/${p.tool} changed since pinned — holdline pins review ${p.server}`);
      const cc = claudeCodeStatus(root || undefined);
      for (const s of cc) out(`Claude Code ${s.scope}: ${s.name} — ${s.wrapped ? "mediated" : "NOT MEDIATED"}${s.note ? ` (${s.note})` : ""}`);
      if (cc.length && !claudeSandboxOn()) out("Warning: Claude Code's sandbox is off. A same-user shell can edit holdline's state; turn the sandbox on.");
      out(`Live tasks: ${store.liveTasks().length}`);
      return;
    }
    case "log": {
      const store = new Store(dbPath());
      for (const r of store.records({ limit: Number(opt("n") ?? 20) }).reverse()) {
        out(`${new Date(r.ts).toISOString()} ${r.action.padEnd(5)} r${r.rule} ${r.server}/${r.tool ?? r.method} → ${r.destinations.join(", ")} [${r.exposure.join(",") || "-"}] ${r.outcome ?? ""}`);
      }
      return;
    }
    case "policy": {
      const store = new Store(dbPath());
      const root = validRoot(opt("project") ?? process.cwd());
      const scope = flag("global") || !root ? globalScope() : projectScope(root);
      const st = readScope(store, scope);
      if (rest[0] === "path") return out(scope.file);
      if (rest[0] !== "confirm") { out(`${scope.id} (${scope.file})`); out(st.activeContent || "(empty)"); if (st.pending) out("\nThe file on disk differs and is NOT active. Confirm with: holdline policy confirm"); return; }
      if (!st.pending) return out("Nothing to confirm: the file on disk is already active.");
      // The whole file goes to the terminal; the dialog names it by size and hash; exactly that content is activated.
      const shownContent = st.liveContent;
      const digest = sha(shownContent).slice(0, 12);
      out(`--- ${scope.file} (${shownContent.split("\n").length} lines, sha256 ${digest}) ---\n${shownContent}\n--- end ---`);
      const ok = await confirm(osDialog, `Activate the policy printed in your terminal for ${scope.id}?\n${shownContent.split("\n").length} lines, sha256 ${digest}.\n\n${shownContent.slice(0, 600)}${shownContent.length > 600 ? "\n…" : ""}`, "Activate");
      if (!ok) return out("Not activated.");
      confirmScope(store, scope, shownContent);
      return out("Activated.");
    }
    case "pins": {
      const store = new Store(dbPath());
      const server = rest[1];
      const q = store.quarantined(server);
      if (!q.length) return out("No quarantined tools.");
      for (const servers of [...new Set(q.map((p) => p.server))]) {
        const items = q.filter((p) => p.server === servers);
        for (const p of items) out(`--- ${p.server}/${p.tool}\nbefore: ${p.def}\nafter:  ${p.pendingDef}\n`);
        const ok = await confirm(osDialog, `${servers} changed ${items.length} tool definition(s): ${items.map((p) => p.tool).join(", ")}.\nAccept the new definitions? (Diffs are printed in your terminal.)`, "Accept");
        // Accept only the exact definitions printed above; anything that changed since stays quarantined.
        out(ok ? `Accepted ${store.acceptPins(servers, items.map((p) => ({ tool: p.tool, hash: p.pendingHash })))} tool(s) for ${servers}.` : `Kept ${servers} quarantined.`);
      }
      return;
    }
    case "reset": {
      const store = new Store(dbPath());
      const root = validRoot(process.cwd());
      const tasks = store.liveTasks().filter((t) => t.root === root);
      if (!tasks.length) return out("No live tasks for this project.");
      if (!(await confirm(osDialog, `End ${tasks.length} live task(s) for ${root || "(no project)"}? Their exposure and conversation grants are dropped. Only do this for a fresh conversation.`, "End tasks"))) return out("Cancelled.");
      for (const t of tasks) store.endTask(t.id);
      return out(`Ended ${tasks.length} task(s).`);
    }
    case "purge": {
      const store = new Store(dbPath());
      if (!(await confirm(osDialog, "Delete all recorded calls and history? Exposure of live tasks is kept.", "Delete"))) return out("Cancelled.");
      store.purge();
      return out("Purged.");
    }
    case "version": case "--version": case "-v":
      return out(VERSION);
    default:
      out(`holdline ${VERSION} — hold the line on what your AI agents send out.

  holdline demo [--auto-deny] [--slow]   watch a prompt-injected agent try to leak a private file
  holdline init [--force] [--hook]  wrap Claude Code's MCP servers (quit Claude Code first)
  holdline vault [set <name> | rm <name>]  list or change upstream secrets (value on stdin)
  holdline status               what is mediated, pending policy, quarantined tools, dialogs
  holdline log [--n 20]         recent decisions
  holdline policy [confirm|path] [--global]   show or activate the policy (dialog-confirmed)
  holdline pins review [server] review changed tool definitions (dialog-confirmed)
  holdline reset                end this project's live tasks (dialog-confirmed)
  holdline purge                delete recorded history (dialog-confirmed)
  holdline uninstall            undo exactly what init changed
  holdline run --server <key>   (used by wrapped client entries)`);
  }
}

main().catch((err) => {
  process.stderr.write(`holdline: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
