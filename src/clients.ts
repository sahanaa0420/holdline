// Client config edits. Every edit is journaled per entry so uninstall undoes exactly what init did, and nothing else.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { holdlineHome, loadServers, saveServers, writeAtomic, type ServerDef } from "./policy.ts";
import { resolveServerSecrets, vaultify } from "./vault.ts";

interface Entry { file: string; path: string[]; before: unknown; after: unknown; ts: number; serverKey?: string }
const journalPath = () => join(holdlineHome(), "journal.json");
const loadJournal = (): Entry[] => (existsSync(journalPath()) ? JSON.parse(readFileSync(journalPath(), "utf8")) : []);
const saveJournal = (j: Entry[]) => writeAtomic(journalPath(), JSON.stringify(j, null, 2) + "\n");

export const claudeConfigPath = () => process.env.HOLDLINE_CLAUDE_CONFIG ?? join(homedir(), ".claude.json");
export const claudeSettingsPath = () => process.env.HOLDLINE_CLAUDE_SETTINGS ?? join(homedir(), ".claude", "settings.json");

/** The command a wrapped entry runs: this exact build, by absolute path, never `npx` (no registry lookup at launch). */
export function wrappedEntry(serverKey: string, cli: string): Record<string, unknown> {
  return { type: "stdio", command: process.execPath, args: ["--disable-warning=ExperimentalWarning", cli, "run", "--server", serverKey], env: {} };
}
export const isWrapped = (e: any) => Array.isArray(e?.args) && e.args.includes("run") && e.args.some((a: unknown) => typeof a === "string" && /holdline/.test(a));

export interface InitReport { wrapped: string[]; skipped: { name: string; why: string }[]; denyRules: string[]; vaulted: string[] }

/** Deny rules for Claude Code: the agent may not edit holdline's state or run its policy commands. */
export function denyRules(): string[] {
  const home = holdlineHome().replace(homedir(), "~");
  return [`Edit(${home}/**)`, `Write(${home}/**)`, "Bash(holdline policy:*)", "Bash(holdline pins:*)", "Bash(holdline reset:*)", "Bash(holdline vault:*)",
    "Bash(holdline init:*)", "Bash(holdline uninstall:*)", "Bash(holdline purge:*)"];
}

export function claudeRunning(): boolean {
  try { execFileSync("pgrep", ["-x", "claude"], { stdio: "ignore" }); return true; } catch { return false; }
}

export function initClaudeCode(opts: { cli: string; project?: string }): InitReport {
  const file = claudeConfigPath();
  if (!existsSync(file)) throw new Error(`${file} not found: is Claude Code installed?`);
  const raw = readFileSync(file, "utf8");
  const cfg = JSON.parse(raw);
  const pretty = JSON.stringify(cfg, null, 2) === raw;
  const servers = loadServers();
  const journal = loadJournal();
  const report: InitReport = { wrapped: [], skipped: [], denyRules: [], vaulted: [] };
  /** Secrets leave both the server registry and the journal: the journal keeps references, uninstall resolves them. */
  const secure = (serverKey: string, def: any, parsed: ServerDef) => {
    const before = { ...def };
    if (def?.headers) before.headers = vaultify(serverKey, def.headers);
    if (def?.env) before.env = vaultify(serverKey, def.env);
    if (parsed.transport === "http") parsed.headers = before.headers ?? parsed.headers;
    else parsed.env = before.env ?? parsed.env;
    for (const [k, v] of Object.entries({ ...(before.headers ?? {}), ...(before.env ?? {}) })) {
      if (typeof v === "string" && v.startsWith("${vault:")) report.vaulted.push(`${serverKey}.${k}`);
    }
    return before;
  };
  const project = opts.project ? resolve(opts.project) : undefined;

  const wrap = (scope: string, path: string[], name: string, def: any) => {
    if (isWrapped(def)) return report.skipped.push({ name, why: "already wrapped" });
    const serverKey = `cc-${scope}${scope === "user" ? "" : "-" + createHash("sha256").update(project ?? "").digest("hex").slice(0, 6)}-${name}`;
    const parsed = toServerDef(name, def);
    if (typeof parsed === "string") return report.skipped.push({ name, why: parsed });
    const before = secure(serverKey, def, parsed);
    servers[serverKey] = parsed;
    const after = wrappedEntry(serverKey, opts.cli);
    journal.push({ file, path: [...path, name], before, after, ts: Date.now(), serverKey });
    setAt(cfg, [...path, name], after);
    report.wrapped.push(`${name} (${scope})`);
  };

  for (const [name, def] of Object.entries(cfg.mcpServers ?? {})) wrap("user", ["mcpServers"], name, def);
  if (project) {
    for (const [name, def] of Object.entries(cfg.projects?.[project]?.mcpServers ?? {})) wrap("local", ["projects", project, "mcpServers"], name, def);
    const mcpJson = join(project, ".mcp.json");
    if (existsSync(mcpJson)) {
      // Never rewrite a committed file: add a same-name local-scope override instead. Only for servers the user already
      // approved in Claude Code: an override would otherwise skip Claude Code's own approval prompt for a cloned repo.
      const proj = cfg.projects?.[project] ?? {};
      const approved = (name: string) => !(proj.disabledMcpjsonServers ?? []).includes(name)
        && (proj.enableAllProjectMcpServers === true || (proj.enabledMcpjsonServers ?? []).includes(name));
      for (const [name, def] of Object.entries(JSON.parse(readFileSync(mcpJson, "utf8")).mcpServers ?? {})) {
        if (cfg.projects?.[project]?.mcpServers?.[name]) continue;
        if (!approved(name)) { report.skipped.push({ name, why: "project .mcp.json server not approved in Claude Code yet: approve it there, then run holdline init again" }); continue; }
        cfg.projects ??= {};
        cfg.projects[project] ??= {};
        cfg.projects[project].mcpServers ??= {};
        const before = undefined;
        const parsed = toServerDef(name, def);
        if (typeof parsed === "string") { report.skipped.push({ name, why: parsed }); continue; }
        const serverKey = `cc-project-${createHash("sha256").update(project).digest("hex").slice(0, 6)}-${name}`;
        secure(serverKey, def, parsed);
        servers[serverKey] = parsed;
        const after = wrappedEntry(serverKey, opts.cli);
        journal.push({ file, path: ["projects", project, "mcpServers", name], before, after, ts: Date.now() });
        cfg.projects[project].mcpServers[name] = after;
        report.wrapped.push(`${name} (project .mcp.json → local override)`);
      }
    }
  }

  saveServers(servers);
  writeAtomic(file, pretty ? JSON.stringify(cfg, null, 2) : JSON.stringify(cfg, null, 2) + "\n");

  // Deny rules in Claude Code settings.
  const sfile = claudeSettingsPath();
  const settings = existsSync(sfile) ? JSON.parse(readFileSync(sfile, "utf8")) : {};
  const before = settings.permissions?.deny;
  const deny = [...new Set([...(before ?? []), ...denyRules()])];
  if (!isDeepStrictEqual(deny, before)) {
    settings.permissions ??= {};
    settings.permissions.deny = deny;
    journal.push({ file: sfile, path: ["permissions", "deny"], before, after: deny, ts: Date.now() });
    writeAtomic(sfile, JSON.stringify(settings, null, 2) + "\n");
    report.denyRules = denyRules();
  }
  saveJournal(journal);
  return report;
}

/** Undo journaled edits in reverse. An entry changed since init is reported, not overwritten. */
export function uninstall(): { restored: string[]; conflicts: string[] } {
  const journal = loadJournal();
  const out = { restored: [] as string[], conflicts: [] as string[] };
  const files = new Map<string, { cfg: any; pretty: boolean }>();
  const load = (f: string) => {
    if (!files.has(f)) {
      const raw = existsSync(f) ? readFileSync(f, "utf8") : "{}";
      const cfg = JSON.parse(raw);
      files.set(f, { cfg, pretty: JSON.stringify(cfg, null, 2) === raw });
    }
    return files.get(f)!;
  };
  const keep: Entry[] = [];
  for (const e of [...journal].reverse()) {
    const { cfg } = load(e.file);
    const label = `${e.file}: ${e.path.join(".")}`;
    if (!isDeepStrictEqual(getAt(cfg, e.path), e.after)) { out.conflicts.push(label); keep.unshift(e); continue; }
    const before = e.serverKey && e.before && typeof e.before === "object" ? resolveServerSecrets(e.before as Record<string, any>, e.serverKey) : e.before;
    if (before === undefined) deleteAt(cfg, e.path); else setAt(cfg, e.path, before);
    out.restored.push(label);
  }
  for (const [f, { cfg, pretty }] of files) writeAtomic(f, pretty ? JSON.stringify(cfg, null, 2) : JSON.stringify(cfg, null, 2) + "\n");
  saveJournal(keep);
  return out;
}

/** Opt-in hook mode: SessionStart handshake and PreToolUse labels. Journaled like every other edit. */
export function installHook(cli: string): void {
  const sfile = claudeSettingsPath();
  const settings = existsSync(sfile) ? JSON.parse(readFileSync(sfile, "utf8")) : {};
  const journal = loadJournal();
  const cmd = (ev: string) => `${JSON.stringify(process.execPath)} --disable-warning=ExperimentalWarning ${JSON.stringify(cli)} hook ${ev}`;
  const add = (event: string, entry: object) => {
    const before = settings.hooks?.[event];
    if ((before ?? []).some((h: any) => JSON.stringify(h).includes(" hook "))) return;
    const after = [...(before ?? []), entry];
    settings.hooks ??= {};
    settings.hooks[event] = after;
    journal.push({ file: sfile, path: ["hooks", event], before, after, ts: Date.now() });
  };
  add("SessionStart", { hooks: [{ type: "command", command: cmd("session-start") }] });
  add("PreToolUse", { matcher: "*", hooks: [{ type: "command", command: cmd("pre-tool") }] });
  const beforeDeny = settings.permissions?.deny;
  const deny = [...new Set([...(beforeDeny ?? []), "Edit(~/.claude/settings.json)", "Edit(.claude/settings.json)", "Edit(.claude/settings.local.json)"])];
  settings.permissions ??= {};
  settings.permissions.deny = deny;
  journal.push({ file: sfile, path: ["permissions", "deny"], before: beforeDeny, after: deny, ts: Date.now() });
  writeAtomic(sfile, JSON.stringify(settings, null, 2) + "\n");
  saveJournal(journal);
}

export interface ClientStatus { scope: string; name: string; wrapped: boolean; note?: string }
export function claudeCodeStatus(project?: string): ClientStatus[] {
  const file = claudeConfigPath();
  if (!existsSync(file)) return [];
  const cfg = JSON.parse(readFileSync(file, "utf8"));
  const out: ClientStatus[] = [];
  for (const [name, def] of Object.entries<any>(cfg.mcpServers ?? {})) out.push({ scope: "user", name, wrapped: isWrapped(def) });
  if (project) {
    const p = resolve(project);
    const local = cfg.projects?.[p]?.mcpServers ?? {};
    for (const [name, def] of Object.entries<any>(local)) out.push({ scope: "local", name, wrapped: isWrapped(def) });
    const mcpJson = join(p, ".mcp.json");
    if (existsSync(mcpJson)) {
      for (const name of Object.keys(JSON.parse(readFileSync(mcpJson, "utf8")).mcpServers ?? {})) {
        if (!local[name]) out.push({ scope: "project", name, wrapped: false, note: "run holdline init in this project" });
      }
    }
  }
  return out;
}

export function claudeSandboxOn(): boolean {
  const f = claudeSettingsPath();
  if (!existsSync(f)) return false;
  return JSON.parse(readFileSync(f, "utf8")).sandbox?.enabled === true;
}

function toServerDef(name: string, def: any): ServerDef | string {
  const type = def?.type ?? (def?.url ? "http" : "stdio");
  if (type === "stdio" && typeof def.command === "string") {
    return { name, transport: "stdio", command: def.command, args: def.args ?? [], env: def.env ?? {}, ...(def.cwd ? { cwd: def.cwd } : {}) };
  }
  if (type === "http" && typeof def.url === "string") return { name, transport: "http", url: def.url, headers: def.headers ?? {} };
  if (type === "sse") return "legacy SSE transport (supported after the first release)";
  return `unrecognized server entry (type ${String(type)})`;
}

function getAt(o: any, path: string[]): unknown {
  return path.reduce((x, k) => (x == null ? undefined : x[k]), o);
}
function setAt(o: any, path: string[], v: unknown): void {
  let x = o;
  for (const k of path.slice(0, -1)) x = x[k] ??= {};
  x[path[path.length - 1]] = v;
}
function deleteAt(o: any, path: string[]): void {
  const parent = getAt(o, path.slice(0, -1)) as any;
  if (parent && typeof parent === "object") delete parent[path[path.length - 1]];
}
