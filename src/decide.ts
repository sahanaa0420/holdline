// Pure decision rules. No I/O. Precedence: deny > hold-public > hold-destructive > allow-granted > hold-outside > allow.
import type { Label } from "./store.ts";

export type Effect = "read" | "write" | "send" | "destructive";
export interface Dest { id: string; visibility?: "public" | "private" }
export type Action = "allow" | "hold" | "deny";

export interface DecideInput {
  exposure: Label[];
  effect: Effect;
  destinations: Dest[];
  /** Grant entries, e.g. "fs:/repo/", "host:api.example.com", "upstream:docs", "local". */
  grant: string[];
  /** Destinations the grant marks `public: allow`. */
  publicOk: string[];
  denied?: string;      // rule 1 reason: protected path, quarantined tool, explicit deny
}

export interface Decision {
  action: Action;
  rule: 1 | 2 | 3 | 4 | 5 | 6;
  /** Destinations outside the grant (rule 5) or public ones (rule 2). */
  culprits: Dest[];
  reason: string;
}

export function decide(i: DecideInput): Decision {
  const exposed = new Set(i.exposure);
  if (i.denied) return { action: "deny", rule: 1, culprits: [], reason: i.denied };

  if (exposed.has("private")) {
    const pub = i.destinations.filter((d) => d.visibility === "public" && !i.publicOk.includes(d.id));
    if (pub.length) return { action: "hold", rule: 2, culprits: pub, reason: "private data could reach a public destination" };
  }
  if (exposed.has("untrusted") && i.effect === "destructive") {
    return { action: "hold", rule: 3, culprits: [], reason: "destructive call after untrusted content" };
  }
  const outside = i.destinations.filter((d) => !granted(d.id, i.grant));
  if (!outside.length) return { action: "allow", rule: 4, culprits: [], reason: "every destination is inside the grant" };
  if (exposed.size) return { action: "hold", rule: 5, culprits: outside, reason: "destination outside the grant after exposure" };
  return { action: "allow", rule: 6, culprits: [], reason: "no exposure yet" };
}

/** Is a destination covered by any grant entry? `unknown` never is; `local` always is. */
export function granted(dest: string, grant: string[]): boolean {
  if (dest === "unknown" || dest.startsWith("unknown:")) return false;
  if (dest === "local") return true;
  return matches(dest, grant);
}

/** Pattern match shared by grants and deny lists: exact, fs prefix on a path boundary, host wildcard. */
export function matches(dest: string, entries: string[]): boolean {
  for (const g of entries) {
    if (g === dest) return true;
    if (g.startsWith("fs:") && g.endsWith("/") && dest.startsWith("fs:") && (dest + "/").startsWith(g)) return true;
    if (g.startsWith("host:*.") && dest.startsWith("host:") && dest.endsWith(g.slice("host:*".length))) return true;
  }
  return false;
}

/** The text the model sees when a call is not forwarded. Each names its own rule (no false "outside the grant"). */
export function denyMessage(d: Decision, exposure: Label[], cause: "denied" | "timeout" | "no-gui" | "cancelled" = "denied"): string {
  const ids = d.culprits.map((c) => c.id).join(", ");
  const exp = exposure.join(" and ") || "nothing";
  const tail = "Only a person can approve it, in the holdline dialog. Do not retry it or send this data another way. Tell the user what you were trying to do.";
  const why = {
    denied: "A person denied it.",
    timeout: "Nobody answered the approval dialog in time.",
    "no-gui": "No approval dialog can be shown on this machine, so holdline denies it (fail closed).",
    cancelled: "The request was cancelled.",
  }[cause];
  switch (d.rule) {
    case 1: return `holdline blocked this call (rule 1): ${d.reason}. This rule cannot be overridden from a dialog.`;
    case 2: return `holdline held this call (rule 2): it would publish to ${ids}, which is public, after the session was exposed to ${exp}. ${why} ${tail}`;
    case 3: return `holdline held this call (rule 3): it is destructive and the session was exposed to untrusted content. ${why} ${tail}`;
    case 5: return `holdline held this call (rule 5): it would send data to ${ids}, outside this task's grant, after the session was exposed to ${exp}. ${why} ${tail}`;
    default: return `holdline could not forward this call: ${d.reason}.`;
  }
}

/** Fail-closed text when storage or classification fails. */
export function failClosedMessage(err: unknown): string {
  return `holdline could not decide or record this call, so it was not sent (fail closed): ${err instanceof Error ? err.message : String(err)}`;
}
