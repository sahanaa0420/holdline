// Relays raw JSON-RPC between one client and one upstream MCP server. Steps in only on guarded methods;
// everything else (initialize, lists, progress, cancellation, notifications, elicitation) passes through untouched.
//
//   client ──front──▶ guard(): classify → tx{exposure, grants → decide → record} → allow | deny | hold(dialog) ──▶ upstream
//   client ◀──front── tx{addLabels} (committed BEFORE forwarding) ◀── result ◀── upstream
import { fileURLToPath } from "node:url";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import type { JSONRPCMessage } from "@modelcontextprotocol/sdk/types.js";
import { classify, resultLabels, toolHash, type Classified, type ToolMeta } from "./classify.ts";
import { decide, denyMessage, failClosedMessage, matches, type Decision } from "./decide.ts";
import type { DialogFn } from "./dialog.ts";
import { editScope, globalScope, projectScope, validRoot, view, type ServerDef } from "./policy.ts";
import type { Label, Store, Task } from "./store.ts";

const MAX_PROMPTS = 4;
const GUARDED = new Set(["tools/call", "resources/read", "prompts/get", "completion/complete"]);
const PER_CONVERSATION = new Set(["claude-code", "codex", "codex-mcp-client"]);

export interface RelayOptions {
  server: ServerDef;
  front: Transport;
  upstream: Transport;
  store: Store;
  dialog: DialogFn;
  /** The client process: all of one conversation's servers share it. */
  clientPid: number;
  cwd: string;
  holdTimeoutSec?: number;
  log?: (msg: string) => void;
}

type Msg = any;
const key = (id: unknown) => `${typeof id}:${String(id)}`;

export async function runRelay(o: RelayOptions): Promise<void> {
  const { server, front, upstream, store } = o;
  const log = o.log ?? (() => {});
  const holdTimeoutSec = o.holdTimeoutSec ?? 120;

  let clientName = "unknown";
  let clientHasRoots = false;
  let root = "";
  let task: Task | undefined;
  const forwarded = new Map<string, { method: string; recordId: number; started: number }>();
  const held = new Map<string, AbortController>();
  const lists = new Set<string>();
  const initializes = new Set<string>();
  const own = new Map<string, (m: Msg) => void>();
  const toolMeta = new Map<string, ToolMeta>();
  let ownSeq = 0;

  const toClient = (m: Msg) => front.send(m as JSONRPCMessage).catch((e) => log(`send to client failed: ${e}`));
  const toUpstream = (m: Msg) => upstream.send(m as JSONRPCMessage).catch((e) => {
    log(`send upstream failed: ${e}`);
    if (m.id !== undefined && m.method) toClient({ jsonrpc: "2.0", id: m.id, error: { code: -32603, message: `upstream ${server.name} unavailable: ${e}` } });
  });

  function ownRequest(method: string, params: unknown, timeoutMs: number): Promise<Msg> {
    const id = `holdline-${++ownSeq}`;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => { own.delete(key(id)); reject(new Error(`${method} timed out`)); }, timeoutMs);
      own.set(key(id), (m) => { clearTimeout(t); m.error ? reject(new Error(m.error.message)) : resolve(m.result); });
      toClient({ jsonrpc: "2.0", id, method, params });
    });
  }

  let taskReady: Promise<Task> | undefined;
  // A failed setup (for example a locked database) is not memoized: the next guarded call retries it.
  const ensureTask = () => (taskReady ??= (async () => {
    let dir = o.cwd;
    if (clientHasRoots) {
      try {
        const res = await ownRequest("roots/list", {}, 3000);
        const uri = res?.roots?.[0]?.uri;
        if (typeof uri === "string" && uri.startsWith("file://")) dir = fileURLToPath(uri);
      } catch (e) { log(`roots/list: ${e}`); }
    }
    root = validRoot(dir);
    const pv = view(store, root);
    const start: Label[] = pv.clients[clientName]?.start === "empty" ? [] : ["private", "untrusted"];
    task = store.task({ client: clientName, root, clientPid: o.clientPid }, start);
    log(`task ${task.id} client=${clientName} root=${root || "(none)"} exposure=${task.exposure.join(",") || "none"}`);
    return task;
  })().catch((err) => { taskReady = undefined; throw err; }));

  /** Rules plus grants for this task, read inside the caller's transaction. */
  function decideNow(t: Task, c: Classified, denied: string | undefined): { d: Decision; exposure: Label[]; version: string } {
    const pv = view(store, root);
    const exposure = store.exposure(t.id);
    const tg = store.taskGrants(t.id);
    const d = decide({
      exposure, effect: c.effect, destinations: c.destinations, denied,
      grant: [...pv.grant, ...tg.filter((g) => g.kind === "dest").map((g) => g.destination)],
      publicOk: [...pv.publicOk, ...tg.filter((g) => g.kind === "public").map((g) => g.destination)],
    });
    return { d, exposure, version: pv.version };
  }

  /** Client → upstream request on a guarded method, or upstream → client sampling request. */
  async function guard(m: Msg, direction: "out" | "sampling"): Promise<void> {
    const started = performance.now();
    const method: string = m.method;
    const tool: string | undefined = method === "tools/call" ? m.params?.name : undefined;
    const reply = direction === "out" ? toClient : toUpstream;
    const pass = direction === "out" ? toUpstream : toClient;
    const blocked = (text: string) => reply(
      method === "tools/call"
        ? { jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text }], isError: true } }
        : { jsonrpc: "2.0", id: m.id, error: { code: -32001, message: text } },
    );
    let t: Task;
    try { t = await ensureTask(); } catch (err) { log(`task: ${err}`); return void blocked(failClosedMessage(err)); }

    /** Classification depends on policy (profiles, deny list), so it is redone after any policy change. */
    const classifyNow = (): { c: Classified; denied?: string } => {
      const pv = view(store, root);
      const c = classify(server, pv.servers[server.name], method, m.params, tool ? toolMeta.get(tool) : undefined);
      let denied = c.denied;
      if (tool && store.getPin(server.name, tool)?.status === "quarantined") {
        denied ??= `tool "${tool}" changed since it was pinned; review it with: holdline pins review ${server.name}`;
      }
      const explicit = c.destinations.find((d) => matches(d.id, pv.deny)); // same matcher as grants: prefixes, wildcards
      if (explicit) denied ??= `${explicit.id} is denied by policy`;
      return { c, denied };
    };

    let c: Classified, first: { d: Decision; exposure: Label[] }, recordId: number, denied: string | undefined;
    try {
      ({ c, denied } = classifyNow());
      ({ first, recordId } = store.tx(() => {
        const first = decideNow(t, c, denied);
        const recordId = store.record({
          taskId: t.id, server: server.name, method, tool, effect: c.effect, destinations: c.destinations.map((d) => d.id),
          exposure: first.exposure, action: first.d.action, rule: first.d.rule, argsHash: c.argsHash, argKeys: c.argKeys,
          preview: first.d.action === "allow" ? undefined : c.preview,
        });
        return { first, recordId };
      }));
    } catch (err) {
      log(`fail closed: ${err}`);
      return void blocked(failClosedMessage(err));
    }

    const done = (outcome: string) => { try { store.finish(recordId, outcome, performance.now() - started); } catch (e) { log(`finish: ${e}`); } };
    const send = () => {
      if (direction === "out") forwarded.set(key(m.id), { method, recordId, started });
      else done("forwarded");
      pass(m);
    };

    if (first.d.action === "allow") return void send();
    if (first.d.action === "deny") { done("denied"); return void blocked(denyMessage(first.d, first.exposure)); }

    // ---- hold: the decision row is committed; no transaction is open while a person decides.
    const ac = new AbortController();
    const holdKey = `${direction}:${key(m.id)}`; // client requests and upstream sampling requests have separate id spaces
    held.set(holdKey, ac);
    const token = m.params?._meta?.progressToken;
    let n = 0;
    const keepAlive = direction === "out" && token !== undefined
      ? setInterval(() => toClient({ jsonrpc: "2.0", method: "notifications/progress", params: { progressToken: token, progress: ++n, message: "Waiting for approval in the holdline dialog" } }), 10_000)
      : undefined;
    let d = first.d, exposure = first.exposure;
    try {
      for (let round = 0; ; round++) {
        if (round === MAX_PROMPTS) throw new Error(`still held after ${MAX_PROMPTS} answers`);
        const prof = view(store, root).servers[server.name];
        const choices = choicesFor(d, clientName, { hasRoot: !!root, server: server.name, appPathsOffer: server.transport === "http" && !prof?.cwd && !prof?.app_paths });
        const answer = await o.dialog({ title: "holdline", message: dialogText(server, method, tool, c, d, exposure), choices: choices.map((x) => x.label), timeoutSec: holdTimeoutSec, signal: ac.signal });
        if (ac.signal.aborted) return void done("cancelled");
        const choice = choices.find((x) => x.label === answer);
        if (!choice || choice.kind === "deny") {
          done(answer === null ? "timeout" : "denied");
          return void blocked(denyMessage(d, exposure, answer === null ? "timeout" : "denied"));
        }
        if (choice.kind === "task") store.tx(() => store.addTaskGrants(t.id, d.culprits.map((x) => x.id), d.rule === 2 ? "public" : "dest"));
        if (choice.kind === "always" || choice.kind === "app_paths") {
          try {
            if (choice.kind === "always") allowAlways(d.culprits.map((x) => x.id));
            else editScope(store, globalScope(), (doc) => { doc.servers ??= {}; doc.servers[server.name] = { ...doc.servers[server.name], app_paths: true }; });
          } catch (e) {
            // The policy has edits waiting for confirmation: never overwrite them. Allow for this conversation instead.
            log(`always: ${e}`);
            store.tx(() => store.addTaskGrants(t.id, d.culprits.map((x) => x.id).filter((id) => !id.startsWith("unknown")), "dest"));
          }
          ({ c, denied } = classifyNow());
        }
        const next = store.tx(() => decideNow(t, c, denied));
        exposure = next.exposure;
        if (next.d.action === "allow" || (choice.kind === "once" && next.d.rule === d.rule)) {
          done(`released:${choice.kind}`);
          return void send();
        }
        if (next.d.action === "deny") { done("denied"); return void blocked(denyMessage(next.d, exposure)); }
        d = next.d; // a different rule holds now: ask again, naming it
      }
    } catch (err) {
      done("error");
      return void blocked(failClosedMessage(err));
    } finally {
      if (keepAlive) clearInterval(keepAlive);
      held.delete(holdKey);
    }
  }

  /** "Always allow" from the rule 5 dialog. The click is the confirmation. */
  function allowAlways(ids: string[]): void {
    for (const id of ids) {
      if (id.startsWith("upstream:")) {
        const name = id.slice("upstream:".length);
        editScope(store, globalScope(), (doc) => { doc.servers ??= {}; doc.servers[name] = { ...doc.servers[name], local: true }; });
      } else {
        editScope(store, root ? projectScope(root) : globalScope(), (doc) => { doc.grants = [...new Set([...(doc.grants ?? []), id])]; });
      }
    }
  }

  async function onClient(m: Msg): Promise<void> {
    if (m.id !== undefined && m.method) {
      if (m.method === "initialize") {
        clientName = m.params?.clientInfo?.name ?? "unknown";
        clientHasRoots = !!m.params?.capabilities?.roots;
        initializes.add(key(m.id));
      }
      if (m.method === "tools/list") lists.add(key(m.id));
      if (GUARDED.has(m.method)) return guard(m, "out");
      return void toUpstream(m);
    }
    if (m.method) {
      if (m.method === "notifications/cancelled") {
        const h = held.get(`out:${key(m.params?.requestId)}`);
        if (h) return void h.abort(); // never reached the upstream
      }
      toUpstream(m);
      if (m.method === "notifications/initialized") void ensureTask().catch((e) => log(`task: ${e}`));
      return;
    }
    const mine = own.get(key(m.id));
    if (mine) { own.delete(key(m.id)); return mine(m); }
    toUpstream(m);
  }

  async function onUpstream(m: Msg): Promise<void> {
    if (m.id !== undefined && m.method) {
      if (m.method === "sampling/createMessage") return guard(m, "sampling");
      return void toClient(m);
    }
    if (m.method === "notifications/cancelled") {
      const h = held.get(`sampling:${key(m.params?.requestId)}`);
      if (h) return void h.abort(); // a held sampling request never reached the client
    }
    if (m.method) return void toClient(m);
    const k = key(m.id);
    if (initializes.delete(k)) {
      const v = m.result?.protocolVersion;
      if (v) upstream.setProtocolVersion?.(v);
    }
    if (lists.delete(k)) {
      for (const tool of m.result?.tools ?? []) {
        toolMeta.set(tool.name, { annotations: tool.annotations });
        try { store.pin(server.name, tool.name, toolHash(tool), JSON.stringify(tool)); } catch (e) { log(`pin: ${e}`); }
      }
    }
    const f = forwarded.get(k);
    if (f) {
      forwarded.delete(k);
      try {
        const pv = view(store, root);
        store.tx(() => store.addLabels(task!.id, resultLabels(pv.servers[server.name]), `${server.name}:${f.method}`));
        store.finish(f.recordId, m.error ? "upstream-error" : "forwarded", performance.now() - f.started);
      } catch (err) {
        // The model must not see a result whose labels were not recorded.
        return void toClient(f.method === "tools/call"
          ? { jsonrpc: "2.0", id: m.id, result: { content: [{ type: "text", text: failClosedMessage(err) }], isError: true } }
          : { jsonrpc: "2.0", id: m.id, error: { code: -32001, message: failClosedMessage(err) } });
      }
    }
    toClient(m);
  }

  front.onmessage = (m) => void onClient(m).catch((e) => log(`client message: ${e}`));
  upstream.onmessage = (m) => void onUpstream(m).catch((e) => log(`upstream message: ${e}`));
  front.onerror = (e) => log(`front: ${e}`);
  upstream.onerror = (e) => log(`upstream: ${e}`);

  const closed = new Promise<void>((resolve) => {
    front.onclose = () => { for (const h of held.values()) h.abort(); void upstream.close(); resolve(); };
    upstream.onclose = () => { void front.close(); resolve(); };
  });
  await upstream.start();
  await front.start();
  await closed;
}

interface Choice { label: string; kind: "deny" | "once" | "task" | "always" | "app_paths" }

/** Text from arguments, made safe to show: no control characters or line breaks to forge dialog lines, bounded length. */
export function shown(s: string, max = 120): string {
  const clean = s.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, "\u2423");
  return clean.length > max ? clean.slice(0, max - 1) + "…" : clean;
}

export function choicesFor(d: Decision, clientName: string, o: { hasRoot?: boolean; server?: string; appPathsOffer?: boolean } = {}): Choice[] {
  const scope = PER_CONVERSATION.has(clientName) ? "this conversation" : "this app session";
  const ids = d.culprits.map((c) => c.id);
  const list = ids.map((i) => shown(i, 60)).join(", ");
  const base: Choice[] = [{ label: "Deny", kind: "deny" }, { label: "Allow once", kind: "once" }];
  if (d.rule === 3 || ids.includes("unknown")) return base; // "unknown" is never granted: only a one-time release can apply
  if (ids.some((i) => i.startsWith("unknown:"))) {
    // Relative paths sent to an HTTP server whose directory holdline cannot see. One click can declare them app paths.
    return ids.every((i) => i === "unknown:relative") && o.appPathsOffer && o.server
      ? [...base, { label: `Always treat ${shown(o.server, 40)}'s relative paths as app paths, not files`, kind: "app_paths" }]
      : base;
  }
  if (d.rule === 2) return [...base, { label: `Allow publishing to ${list} for ${scope}`, kind: "task" }];
  const out: Choice[] = [...base, { label: `Allow ${list} for ${scope}`, kind: "task" }];
  if (ids.length && ids.every((id) => /^(host:|upstream:|mailto:)/.test(id))) {
    // The label names the scope the click really writes: upstream profiles are global, and with no project so is a grant.
    const what = ids.every((id) => id.startsWith("upstream:"))
      ? `Always allow ${ids.map((i) => shown(i.slice(9), 40)).join(", ")} everywhere (local-only)`
      : `Always allow ${list} ${o.hasRoot ? "for this project" : "everywhere"}`;
    out.push({ label: what, kind: "always" });
  }
  return out;
}

function dialogText(server: ServerDef, method: string, tool: string | undefined, c: Classified, d: Decision, exposure: Label[]): string {
  const what = tool ? `${server.name} → ${shown(tool, 60)}` : `${server.name} → ${method}`;
  const to = (d.culprits.length ? d.culprits : c.destinations).map((x) => shown(x.id, 80) + (x.visibility === "public" ? " (public)" : "")).join(", ");
  const seen = exposure.length ? exposure.map((l) => (l === "private" ? "private data" : "untrusted content")).join(" and ") : "nothing yet";
  return [
    `An AI agent wants to call ${what}.`,
    `Sends to: ${to}`,
    `This session has read: ${seen}.`,
    `Rule ${d.rule}: ${d.reason}.`,
    `Arguments: ${shown(c.preview, 200)}`,
  ].join("\n");
}
