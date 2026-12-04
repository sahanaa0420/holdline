// Native OS dialogs: the only way a held call is released. Nothing an agent can drive from a shell is a release path.
import { execFileSync, spawn } from "node:child_process";

export interface Ask {
  title: string;
  message: string;
  /** choices[0] is the safe default (Deny). */
  choices: string[];
  timeoutSec: number;
  signal?: AbortSignal;
}
/** Returns the chosen label, or null on timeout, cancellation or when no dialog can be shown. */
export type DialogFn = (a: Ask) => Promise<string | null>;

export function detect(): { ok: boolean; tool?: string; reason?: string } {
  if (process.platform === "darwin") {
    try {
      const mgr = execFileSync("launchctl", ["managername"], { encoding: "utf8" }).trim();
      return mgr === "Aqua" ? { ok: true, tool: "osascript" } : { ok: false, reason: `no GUI session (launchctl managername: ${mgr})` };
    } catch {
      return { ok: true, tool: "osascript" };
    }
  }
  if (process.platform === "linux") {
    if (!process.env.DISPLAY && !process.env.WAYLAND_DISPLAY) return { ok: false, reason: "no DISPLAY or WAYLAND_DISPLAY" };
    for (const tool of ["zenity", "kdialog"]) if (which(tool)) return { ok: true, tool };
    return { ok: false, reason: "neither zenity nor kdialog is installed" };
  }
  return { ok: false, reason: `${process.platform} is not supported yet` };
}

export const osDialog: DialogFn = async (a) => {
  const d = detect();
  if (!d.ok) return null;
  if (d.tool === "osascript") return mac(a);
  if (d.tool === "zenity") return zenity(a);
  return kdialog(a);
};

/** For CI and `holdline demo --auto-deny`: always answers with the safe default. Cannot allow anything. */
export const autoDeny: DialogFn = async (a) => a.choices[0] ?? null;

const MORE = "More…";

async function mac(a: Ask): Promise<string | null> {
  const first = a.choices.length > 3 ? [a.choices[0], a.choices[1], MORE] : a.choices;
  const script = [
    "on run argv",
    "set b to items 4 thru -1 of argv",
    "set r to display dialog (item 1 of argv) with title (item 2 of argv) buttons b default button (item 1 of b) giving up after ((item 3 of argv) as integer) with icon caution",
    'if gave up of r then return "__timeout__"',
    "return button returned of r",
    "end run",
  ];
  const out = await run("osascript", [...script.flatMap((l) => ["-e", l]), a.message, a.title, String(a.timeoutSec), ...first], a.signal);
  if (out === null || out === "__timeout__") return null;
  if (out !== MORE) return out;
  const rest = a.choices.slice(2);
  const pick = await run("osascript", [
    "-e", "on run argv",
    "-e", "set r to choose from list (items 2 thru -1 of argv) with title (item 1 of argv) with prompt \"Allow how?\" default items {item 2 of argv}",
    "-e", "if r is false then return \"\"",
    "-e", "return item 1 of r",
    "-e", "end run",
    a.title, ...rest,
  ], a.signal, a.timeoutSec);
  return pick ? pick : a.choices[0];
}

async function zenity(a: Ask): Promise<string | null> {
  const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const [deny, ok, ...extra] = a.choices;
  const args = ["--question", `--title=${a.title}`, `--text=${esc(a.message)}`, `--cancel-label=${deny}`, `--ok-label=${ok ?? deny}`,
    `--timeout=${a.timeoutSec}`, "--icon-name=dialog-warning", ...extra.map((e) => `--extra-button=${e}`)];
  const res = await runCode("zenity", args, a.signal);
  if (!res) return null;
  if (res.code === 0) return ok ?? deny;
  if (res.code === 1) return res.out.trim() || deny;
  return null; // 5 = timeout, anything else = failure
}

async function kdialog(a: Ask): Promise<string | null> {
  const [deny, ok, third, ...rest] = a.choices;
  const args = ["--title", a.title, "--warningyesnocancel", a.message, "--yes-label", ok ?? deny, "--no-label", third ?? deny, "--cancel-label", deny];
  const res = await runCode("kdialog", args, a.signal, a.timeoutSec);
  if (!res) return null;
  if (res.code === 0) return ok ?? deny;
  if (res.code === 1 && third) {
    if (!rest.length) return third;
    const pick = await run("kdialog", ["--title", a.title, "--combobox", "Allow how?", third, ...rest, "--default", third], a.signal, a.timeoutSec);
    return pick || deny;
  }
  return deny;
}

function run(cmd: string, args: string[], signal?: AbortSignal, killAfterSec?: number): Promise<string | null> {
  return runCode(cmd, args, signal, killAfterSec).then((r) => (r && r.code === 0 ? r.out.trim() : null));
}

function runCode(cmd: string, args: string[], signal?: AbortSignal, killAfterSec?: number): Promise<{ code: number; out: string } | null> {
  return new Promise((resolve) => {
    if (signal?.aborted) return resolve(null);
    const child = spawn(cmd, args, { stdio: ["ignore", "pipe", "ignore"] });
    let out = "";
    child.stdout.on("data", (d) => (out += d));
    const kill = () => child.kill("SIGTERM");
    signal?.addEventListener("abort", kill, { once: true });
    const timer = killAfterSec ? setTimeout(kill, killAfterSec * 1000) : undefined;
    child.on("error", () => resolve(null));
    child.on("close", (code) => {
      if (timer) clearTimeout(timer);
      signal?.removeEventListener("abort", kill);
      resolve(signal?.aborted ? null : { code: code ?? -1, out });
    });
  });
}

function which(cmd: string): boolean {
  try { execFileSync("which", [cmd], { stdio: "ignore" }); return true; } catch { return false; }
}
