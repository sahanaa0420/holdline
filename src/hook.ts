// Opt-in hook mode (Claude Code). Without it every session starts exposed. With it, a session starts clean and
// built-in tool use adds labels before the tool runs. Best-effort by design: it trusts the hook to run and cannot
// see content already in the model's context when the session starts (README, "What it does not protect").
import { execFileSync } from "node:child_process";
import { resolve, sep } from "node:path";
import { validRoot } from "./policy.ts";
import { type Label, Store } from "./store.ts";

const CLIENT = "claude-code";
// The whole command must be one of these, with at most simple relative-path arguments. No control characters, no
// options, no absolute, home or parent paths. `cat`, `git show` and friends can surface untrusted content.
const SAFE_BASH = /^(git status|git diff|git branch|pwd|ls)( (?![-~/.])[A-Za-z0-9_][A-Za-z0-9_./-]*)*$/;

/** Labels a built-in tool call adds. Unknown tools and anything that can reach the network add both. */
export function hookLabels(toolName: string, input: any, root: string): Label[] {
  const inRoot = (p: unknown) => typeof p === "string" && !!root && (resolve(root, p) + sep).startsWith(root + sep);
  switch (toolName) {
    case "Read": case "NotebookRead":
      return inRoot(input?.file_path ?? input?.notebook_path) ? ["private"] : ["private", "untrusted"];
    case "Grep": case "Glob": case "LS": {
      const p = input?.path ?? root; // no path: the tool searches the project directory
      return inRoot(p) ? ["private"] : ["private", "untrusted"];
    }
    case "WebFetch": case "WebSearch":
      return ["untrusted"];
    case "Edit": case "MultiEdit": case "Write": case "NotebookEdit": case "TodoWrite":
      return [];
    case "Bash":
      return SAFE_BASH.test(String(input?.command ?? "")) && !String(input?.command).includes("..") ? ["private"] : ["private", "untrusted"];
    default:
      // mcp__* tools of wrapped servers are labeled by holdline itself; anything else is assumed both.
      return ["private", "untrusted"];
  }
}

/** The client process. Walks past npm/npx/shell wrappers so a conversation's servers and hooks share it. */
export function clientPid(start = process.ppid): number {
  let pid = start;
  for (let i = 0; i < 4; i++) {
    try {
      const [ppid, ...comm] = execFileSync("ps", ["-o", "ppid=,comm=", "-p", String(pid)], { encoding: "utf8" }).trim().split(/\s+/);
      if (!/(^|\/)(npm|npx|sh|bash|zsh|dash|env)$/.test(comm.join(" "))) return pid;
      pid = Number(ppid);
    } catch { return pid; }
  }
  return pid;
}

export function onHook(store: Store, event: "session-start" | "pre-tool", payload: any, clientPid: number): void {
  const root = validRoot(process.env.CLAUDE_PROJECT_DIR ?? payload?.cwd);
  const key = { client: CLIENT, root, clientPid };
  if (event === "session-start") {
    store.task(key, []); // a handshake before any server starts lets this conversation begin clean
    return;
  }
  const t = store.task(key, ["private", "untrusted"]); // no handshake yet: start exposed (fail safe)
  const labels = hookLabels(String(payload?.tool_name ?? ""), payload?.tool_input, root);
  if (labels.length) store.tx(() => store.addLabels(t.id, labels, `hook:${payload?.tool_name}`));
}
