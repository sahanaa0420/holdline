// Turns an MCP request into {effect, destinations} and a result into labels. Adapters are profile rows, not code paths.
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Dest, Effect } from "./decide.ts";
import { isProtected, type ServerDef, type ServerProfile } from "./policy.ts";
import type { Label } from "./store.ts";

export interface Classified {
  effect: Effect;
  destinations: Dest[];
  /** Rule 1 reason when a destination is a protected path. */
  denied?: string;
  argsHash: string;
  argKeys: string[];
  preview: string;
}

export interface ToolMeta { annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean } }

const DESTRUCTIVE = ["delete", "drop", "destroy", "remove", "purge", "truncate", "wipe", "reset", "revoke", "terminate", "kill", "uninstall", "force"];
const READ = ["get", "list", "read", "search", "find", "query", "show", "describe", "view", "fetch", "lookup", "count", "stat"];
const NET_SCHEME = /^(https?|wss?|ftp):/i;
const MAX_DEPTH = 64;
const EMAIL_KEYS = /^(to|cc|bcc|recipients?|emails?|email_address(es)?)$/i;

/**
 * This machine: the name "localhost" (trailing dot allowed) or an IP literal in 127.0.0.0/8, ::1, 0.0.0.0, or an
 * IPv4-mapped 127/8. DNS names are never loopback here: "127.evil.com" and "x.localhost" go to a resolver.
 * (WHATWG URL parsing already turns decimal and hex IPv4 forms into dotted-decimal.)
 */
export function isLoopback(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (h === "localhost") return true;
  if (isIP(h) === 4) return h.startsWith("127.") || h === "0.0.0.0";
  if (isIP(h) === 6) return h === "::1" || /^::ffff:(127\.|7f[0-9a-f]{2}:)/.test(h);
  return false;
}

/** The upstream itself, as a destination. */
export function networkDest(server: ServerDef, profile?: ServerProfile): Dest {
  if (profile?.local) return { id: "local" };
  if (server.transport === "stdio") return { id: `upstream:${server.name}` };
  const host = hostDest(server.url);
  return { id: host === "host:localhost" ? `upstream:${server.name}` : host };
}

export function hostDest(url: string): string {
  try {
    const h = new URL(url).hostname.toLowerCase();
    return isLoopback(h) ? "host:localhost" : `host:${h.replace(/\.$/, "")}`;
  } catch {
    return "unknown";
  }
}

export function classify(
  server: ServerDef, profile: ServerProfile | undefined, method: string, params: any, meta?: ToolMeta,
): Classified {
  const tool: string | undefined = method === "tools/call" ? params?.name : undefined;
  const args = argsOf(method, params);
  const dests = new Map<string, Dest>();
  const add = (d: Dest) => dests.set(d.id, { ...dests.get(d.id), ...d });
  add(networkDest(server, profile));

  const scanPaths = server.transport === "stdio" || hostDest(server.url) === "host:localhost";
  // A stdio server runs where holdline starts it. A localhost HTTP server runs in its own directory, unknown unless
  // its profile says: relative paths are then checked against every likely base, and traversal is held as unknown.
  const declared = profile?.cwd && isAbsolute(profile.cwd) ? profile.cwd : undefined;
  const cwd: string | undefined = server.transport === "stdio" ? server.cwd || process.cwd() : declared;
  const bases = cwd ? [cwd] : [homedir(), process.cwd()];
  let denied: string | undefined;
  walk(args, () => add({ id: "unknown" }), (key, value) => { // nesting beyond MAX_DEPTH: held, never skipped
    const tmpl = key ? profile?.destination_args?.[key] : undefined;
    if (tmpl) {
      const id = tmpl.replace("{}", value);
      const pub = profile?.public === true || (Array.isArray(profile?.public) && profile.public.includes(id));
      add({ id, visibility: pub ? "public" : "private" });
    }
    const net = networkUrl(value);
    if (net) add({ id: net === "unparseable" ? "unknown" : hostDest(net) }); // any key: urls, base_url, image_url, src…
    if (key && EMAIL_KEYS.test(key)) {
      for (const a of value.split(/[,;\s]+/).filter((x) => x.includes("@"))) add({ id: `mailto:${a.toLowerCase()}` });
    }
    const urls = fileUrlPaths(value);
    if (urls) {
      // file: URLs, whatever the server. One we cannot read confidently is held as unknown (fail closed).
      if (!urls.length) add({ id: "unknown" });
      for (const u of urls) { add({ id: `fs:${u}` }); denied ??= isProtected(u); }
    } else {
      const path = asPath(value, scanPaths, cwd);
      if (path === "unknown") add({ id: "unknown" });
      else if (path) {
        add({ id: `fs:${path}` });
        denied ??= isProtected(path);
      } else if (scanPaths && !cwd && isTraversal(value)) {
        add({ id: "unknown" }); // escapes any directory, app-scoped or not
      } else if (scanPaths && !cwd && !profile?.app_paths && isRelativePath(value)) {
        // Relative to a working directory holdline cannot see. Held, and the dialog can mark the server app_paths.
        add({ id: "unknown:relative" });
      }
    }
    // Protection is broader than labeling: for a local server, ANY string could be read as a path by it.
    if (scanPaths && !denied) denied = protectedTarget(value, bases);
  });

  return {
    effect: effectOf(method, tool, profile, meta),
    destinations: [...dests.values()],
    denied,
    argsHash: createHash("sha256").update(canonical(args ?? null)).digest("hex"),
    argKeys: args && typeof args === "object" ? Object.keys(args) : [],
    preview: JSON.stringify(args ?? null).slice(0, 200),
  };
}

/** Labels every result from this server adds. Servers without a profile are assumed both private and untrusted. */
export function resultLabels(profile?: ServerProfile): Label[] {
  return profile?.results ?? ["private", "untrusted"];
}

function argsOf(method: string, params: any): any {
  switch (method) {
    case "tools/call": return params?.arguments ?? {};
    case "prompts/get": return params?.arguments ?? {};
    case "resources/read": return { uri: params?.uri };
    case "completion/complete": return params?.argument ?? {};
    case "sampling/createMessage": return {};
    default: return params ?? {};
  }
}

function effectOf(method: string, tool: string | undefined, profile?: ServerProfile, meta?: ToolMeta): Effect {
  if (method === "sampling/createMessage") return "send";
  if (method !== "tools/call" || !tool) return "read";
  const a = meta?.annotations ?? {};
  const words = toolWords(tool);
  if (a.destructiveHint === true || words.some((w) => DESTRUCTIVE.some((d) => w.startsWith(d)))) return "destructive";
  if (a.readOnlyHint === true || profile?.read_tools?.includes(tool) || READ.includes(words[0] ?? "")) return "read";
  return "write";
}

/** "deleteRepo" / "delete_repo" / "delete-repo" -> ["delete", "repo"] */
export function toolWords(name: string): string[] {
  return name.replace(/([a-z0-9])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function walk(v: any, tooDeep: () => void, fn: (key: string | undefined, value: string) => void, key?: string, depth = 0): void {
  if (v === null || v === undefined) return;
  if (depth > MAX_DEPTH) return tooDeep();
  if (typeof v === "string") return fn(key, v);
  if (Array.isArray(v)) return v.forEach((x) => walk(x, tooDeep, fn, key, depth + 1));
  if (typeof v === "object") for (const [k, x] of Object.entries(v)) walk(x, tooDeep, fn, k, depth + 1);
}

/**
 * A string a URL parser would read as a network URL (WHATWG: surrounding controls and spaces ignored, "https:\\x" ok).
 * One that starts with a network scheme but does not parse to a host is "unparseable", and held as unknown.
 */
function networkUrl(value: string): string | undefined {
  const v = value.replace(/^[\x00-\x20]+|[\x00-\x20]+$/g, "");
  if (!NET_SCHEME.test(v)) return undefined;
  try { return new URL(v).hostname ? v : "unparseable"; } catch { return "unparseable"; }
}

/** Rule 1 for any string a local server might resolve as a path (bare names, spaces, "~", file:// included). */
function protectedTarget(value: string, bases: string[]): string | undefined {
  if (!value || value.includes("\0")) return undefined;
  const candidates = bases.map((b) => resolve(b, value)); // a server may resolve against its cwd whatever the prefix
  const home = tildePath(value);
  if (home) candidates.push(home);
  candidates.push(...(fileUrlPaths(value) ?? []));
  for (const c of candidates) {
    if (c.length > 4096) continue; // resolved (so "./././…" padding is already collapsed): no OS opens a longer path
    const hit = isProtected(c);
    if (hit) return hit;
  }
  return undefined;
}

/** One line that could be a path: multi-line text (note bodies, file contents) is not treated as one. */
// No length cap here: "./././…" padding collapses on resolve, so any limit applies to resolved paths only.
const pathLike = (v: string) => !/[\n\r\0]/.test(v) && !v.includes("://");

/** A relative path a server could open from its own (unknown) working directory. Spaces are allowed. */
function isRelativePath(value: string): boolean {
  return pathLike(value) && !value.startsWith("/") && !value.startsWith("~")
    && (value.startsWith("./") || value.startsWith("../") || value.includes("/"));
}

/** A ".." segment: escapes any app-scoped directory, so it is held even for app_paths servers. */
function isTraversal(value: string): boolean {
  return pathLike(value) && /(^|\/)\.\.(\/|$)/.test(value);
}

/** "~" and "~/x" are this user's home; "~alice/x" is alice's (sibling of this home, as shells resolve it). */
function tildePath(value: string): string | undefined {
  const m = /^~([^/]*)(?:\/(.*))?$/s.exec(value);
  if (!m) return undefined;
  return resolve(m[1] ? join(dirname(homedir()), m[1]) : homedir(), m[2] ?? "");
}

/**
 * Every path a server might read from a file: URL, strict (Node's fileURLToPath) and lenient (decoded pathname,
 * which accepts hosts and encoded slashes that the strict parser rejects). An empty list means unparseable.
 */
function fileUrlPaths(value: string): string[] | undefined {
  if (!/^file:/i.test(value)) return undefined;
  const out = new Set<string>();
  try { out.add(resolve(fileURLToPath(new URL(value)))); } catch { /* strict parse rejected it */ }
  try { out.add(resolve(decodeURIComponent(new URL(value).pathname))); } catch { /* not a URL at all */ }
  return [...out];
}

/** Strings a local server could treat as a file path: absolute ("/", "//"), home ("~"), or relative with a separator.
 *  Returns the resolved path, "unknown" when it resolves past any real path length, or undefined. */
function asPath(value: string, scan: boolean, cwd: string | undefined): string | undefined {
  if (!scan) return undefined;
  // Absolute and home paths are paths whatever they contain ("://", newlines): never let odd characters skip them.
  if (value.startsWith("/") || value.startsWith("~")) {
    if (value.includes("\0")) return "unknown";
  } else if (!pathLike(value)) return undefined;
  const p = resolvedPath(value, cwd);
  if (!p) return undefined;
  return p.length <= 4096 ? p : "unknown"; // resolved, still longer than any path an OS opens: hold, never skip
}

function resolvedPath(value: string, cwd: string | undefined): string | undefined {
  const home = tildePath(value);
  if (home) return home;
  if (value.startsWith("/")) return resolve(value);
  if (cwd && isRelativePath(value)) return resolve(cwd, value);
  return undefined;
}

/** RFC 8785-style canonical JSON: sorted keys, no whitespace. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as any)[k])}`).join(",")}}`;
}

export function toolHash(tool: any): string {
  const { name, title, description, inputSchema, outputSchema, annotations } = tool ?? {};
  return createHash("sha256").update(canonical({ name, title, description, inputSchema, outputSchema, annotations })).digest("hex");
}
