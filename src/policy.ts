// Owns grants, server definitions, roots, protected paths and confirmed policy snapshots.
// Decisions read confirmed snapshots only; a policy file edited outside holdline has no effect until a person confirms it.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import YAML from "yaml";
import type { Label, Store } from "./store.ts";

export function holdlineHome(): string {
  return resolve(process.env.HOLDLINE_HOME ?? join(homedir(), ".holdline"));
}
export const dbPath = () => join(holdlineHome(), "holdline.db");
export const serversPath = () => join(holdlineHome(), "servers.json");
const policyDir = () => join(holdlineHome(), "policy");

/** One list, used by rule 1 and by the client deny rules that init installs. */
export function protectedPaths(): string[] {
  return [holdlineHome() + sep];
}
export function isProtected(path: string): string | undefined {
  const p = canonicalPath(path);
  if (protectedPaths().some((d) => (p + sep).startsWith(canonicalPath(d) + sep))) return `${path} is holdline's own state`;
  if (basename(p) === "holdline.yaml") return `${path} is a holdline policy file`;
  return undefined;
}

/** Real path (symlinks resolved through the nearest existing ancestor), case-folded where the filesystem usually is. */
export function canonicalPath(path: string): string {
  let p = resolve(path);
  let rest = "";
  for (;;) {
    try { p = realpathSync(p); break; } catch {
      const parent = dirname(p);
      if (parent === p) break;
      rest = join(basename(p), rest);
      p = parent;
    }
  }
  const full = rest ? join(p, rest) : p;
  return process.platform === "darwin" || process.platform === "win32" ? full.toLowerCase() : full;
}

// ---- servers (the original definitions init moved out of client configs)

export type ServerDef =
  | { name: string; transport: "stdio"; command: string; args?: string[]; env?: Record<string, string>; cwd?: string }
  | { name: string; transport: "http"; url: string; headers?: Record<string, string> };

export function loadServers(): Record<string, ServerDef> {
  return existsSync(serversPath()) ? JSON.parse(readFileSync(serversPath(), "utf8")) : {};
}
export function saveServers(servers: Record<string, ServerDef>): void {
  writeAtomic(serversPath(), JSON.stringify(servers, null, 2) + "\n");
}

// ---- policy files

export interface ServerProfile {
  /** Data never leaves this machine through this server. */
  local?: boolean;
  /** Labels every result adds. Default: private and untrusted. */
  results?: Label[];
  /** Argument name -> destination template, e.g. { channel: "chat:{}" }. */
  destination_args?: Record<string, string>;
  /** Destinations this server writes to are public: all of them (true) or the listed ids. */
  public?: boolean | string[];
  read_tools?: string[];
  /** Working directory of a localhost HTTP server (absolute), so relative paths it receives can be checked exactly. */
  cwd?: string;
  /** Relative paths this server receives are scoped by the app itself (e.g. inside a notes vault), not the filesystem. */
  app_paths?: boolean;
}
export interface PolicyDoc {
  grants?: string[];
  public_ok?: string[];
  deny?: string[];
  servers?: Record<string, ServerProfile>;
  clients?: Record<string, { start?: "empty" | "exposed" }>;
}

export interface Scope { id: string; file: string }
export const globalScope = (): Scope => ({ id: "global", file: join(policyDir(), "global.yaml") });
export function projectScope(root: string): Scope {
  const h = createHash("sha256").update(root).digest("hex").slice(0, 16);
  return { id: `project:${root}`, file: join(policyDir(), "projects", `${h}.yaml`) };
}

export interface ScopeState { scope: Scope; active: PolicyDoc; activeContent: string; version: string; pending: boolean; liveContent: string }

export function readScope(store: Store, scope: Scope): ScopeState {
  const live = existsSync(scope.file) ? readFileSync(scope.file, "utf8") : "";
  const snap = store.snapshot(scope.id);
  const activeContent = snap ? snap.content : "";
  return {
    scope, activeContent, liveContent: live, version: sha(activeContent),
    pending: sha(live) !== sha(activeContent),
    active: parsePolicy(activeContent),
  };
}

export function parsePolicy(content: string): PolicyDoc {
  if (!content.trim()) return {};
  const doc = YAML.parse(content);
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) throw new Error("policy must be a YAML mapping");
  return doc as PolicyDoc;
}

/** Make the live file the active policy. Only call after a person confirmed exactly `shown`. */
export function confirmScope(store: Store, scope: Scope, shown?: string): void {
  const live = existsSync(scope.file) ? readFileSync(scope.file, "utf8") : "";
  if (shown !== undefined && live !== shown) throw new Error("the policy file changed after it was shown; nothing was activated");
  parsePolicy(live); // refuse to activate a file that does not parse
  store.saveSnapshot(scope.id, sha(live), live);
}

/** Programmatic edit after a person clicked a dialog option: write the file and activate it in one step. */
export function editScope(store: Store, scope: Scope, mutate: (doc: PolicyDoc) => void): void {
  const cur = readScope(store, scope);
  if (cur.pending) throw new Error(`${scope.file} has edits waiting for confirmation (holdline policy confirm); not overwriting them`);
  const doc = parsePolicy(cur.activeContent);
  mutate(doc);
  const content = YAML.stringify(doc);
  writeAtomic(scope.file, content);
  store.saveSnapshot(scope.id, sha(content), content);
}

// ---- roots and grants

const MARKERS = [".git", "package.json", "pyproject.toml", "Cargo.toml", "go.mod", "pom.xml", "build.gradle", "Gemfile", "composer.json", "deno.json", "mix.exs"];

/** A project directory, or "" when the path is $HOME, /, an ancestor of $HOME, or has no project marker. */
export function validRoot(dir: string | undefined): string {
  if (!dir) return "";
  let p = resolve(dir);
  try { p = realpathSync(p); } catch { return ""; } // compare real paths: on macOS /var is a symlink to /private/var
  const home = resolve(homedir());
  if (p === sep || p === home || (home + sep).startsWith(p + sep)) return "";
  return MARKERS.some((m) => existsSync(join(p, m))) ? p : "";
}

export interface PolicyView {
  grant: string[];
  publicOk: string[];
  deny: string[];
  servers: Record<string, ServerProfile>;
  clients: Record<string, { start?: "empty" | "exposed" }>;
  version: string;
  pending: string[];
}

export function defaultGrant(root: string): string[] {
  return [...(root ? [`fs:${root}/`] : []), "local"];
}

/** Effective policy for a project root (default grant + global + project). Task grants are added by the caller inside its transaction. */
export function view(store: Store, root: string): PolicyView {
  const scopes = [readScope(store, globalScope()), ...(root ? [readScope(store, projectScope(root))] : [])];
  const docs = scopes.map((s) => s.active);
  const deny = docs.flatMap((d) => d.deny ?? []);
  return {
    grant: [...defaultGrant(root), ...docs.flatMap((d) => d.grants ?? [])].filter((g) => !deny.includes(g)),
    publicOk: docs.flatMap((d) => d.public_ok ?? []),
    deny,
    servers: Object.assign({}, ...docs.map((d) => d.servers ?? {})),
    clients: Object.assign({}, ...docs.map((d) => d.clients ?? {})),
    version: sha(scopes.map((s) => s.version).join(",")),
    pending: scopes.filter((s) => s.pending).map((s) => s.scope.id),
  };
}

/** ${VAR} and ${VAR:-default} in command, args, env, url and headers, expanded from the environment as clients do. */
export function expandVars(def: ServerDef, env: Record<string, string | undefined> = process.env): ServerDef {
  const x = (v: string) => v.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g, (_, n: string, dflt?: string) => env[n] ?? dflt ?? "");
  const map = (m?: Record<string, string>) => m && Object.fromEntries(Object.entries(m).map(([k, v]) => [k, x(v)]));
  return def.transport === "stdio"
    ? { ...def, command: x(def.command), args: (def.args ?? []).map(x), env: map(def.env), ...(def.cwd ? { cwd: x(def.cwd) } : {}) }
    : { ...def, url: x(def.url), headers: map(def.headers) };
}

export function sha(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

export function writeAtomic(file: string, content: string): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, content, { mode: 0o600 });
  renameSync(tmp, file);
}
