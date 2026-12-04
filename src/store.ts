// The only module that touches node:sqlite. Every piece of persisted state has its owner here.
import { DatabaseSync } from "node:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";

export type Label = "private" | "untrusted";
export interface TaskKey { client: string; root: string; clientPid: number }
export interface Task { id: number; exposure: Label[] }
export interface Pin { hash: string; def: string; status: "ok" | "quarantined"; pendingHash: string | null; pendingDef: string | null }

const TASK_IDLE_MS = 8 * 60 * 60 * 1000;
const RETENTION_MS = 90 * 24 * 60 * 60 * 1000;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY, client TEXT NOT NULL, root TEXT NOT NULL, client_pid INTEGER NOT NULL,
  exposure TEXT NOT NULL, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS tasks_key ON tasks(client, root, client_pid, last_seen);
CREATE TABLE IF NOT EXISTS exposure_events (
  id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, ts INTEGER NOT NULL, labels TEXT NOT NULL, source TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS task_grants (
  id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL, destination TEXT NOT NULL, kind TEXT NOT NULL, ts INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS records (
  id INTEGER PRIMARY KEY, task_id INTEGER, ts INTEGER NOT NULL, server TEXT NOT NULL, method TEXT NOT NULL,
  tool TEXT, effect TEXT, destinations TEXT NOT NULL, exposure TEXT NOT NULL, action TEXT NOT NULL, rule INTEGER,
  outcome TEXT, args_hash TEXT, arg_keys TEXT, preview TEXT, ms REAL);
CREATE INDEX IF NOT EXISTS records_task_ts ON records(task_id, ts);
CREATE TABLE IF NOT EXISTS pins (
  server TEXT NOT NULL, tool TEXT NOT NULL, hash TEXT NOT NULL, def TEXT NOT NULL, status TEXT NOT NULL,
  pending_hash TEXT, pending_def TEXT, ts INTEGER NOT NULL, PRIMARY KEY (server, tool));
CREATE TABLE IF NOT EXISTS policy_snapshots (
  id INTEGER PRIMARY KEY, scope TEXT NOT NULL, version TEXT NOT NULL, content TEXT NOT NULL, confirmed_at INTEGER NOT NULL);
`;

export class Store {
  readonly db: DatabaseSync;

  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    this.db = new DatabaseSync(path);
    // busy_timeout must be armed before WAL. Even then, switching to WAL and creating the schema on a brand-new file
    // can return "database is locked" without waiting when several processes start together (every MCP server of a
    // client launches at once), so first-time setup retries with backoff and the schema goes in one IMMEDIATE tx.
    this.db.exec("PRAGMA busy_timeout = 5000");
    retryLocked(() => this.db.exec("PRAGMA journal_mode = WAL"));
    this.db.exec("PRAGMA synchronous = NORMAL");
    retryLocked(() => this.tx(() => this.db.exec(SCHEMA)));
  }

  /** Serialized write transaction across processes. Throws (and rolls back) on any failure. */
  tx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const out = fn();
      this.db.exec("COMMIT");
      return out;
    } catch (err) {
      try { this.db.exec("ROLLBACK"); } catch { /* already rolled back */ }
      throw err;
    }
  }

  /** Finds the live task for this key or starts one. Exposure starts as given (every client: both labels). */
  task(key: TaskKey, start: Label[], now = Date.now()): Task {
    return this.tx(() => {
      const row = this.db.prepare(
        "SELECT id, exposure FROM tasks WHERE client = ? AND root = ? AND client_pid = ? AND last_seen > ? ORDER BY id DESC LIMIT 1",
      ).get(key.client, key.root, key.clientPid, now - TASK_IDLE_MS) as { id: number; exposure: string } | undefined;
      if (row) {
        this.db.prepare("UPDATE tasks SET last_seen = ? WHERE id = ?").run(now, row.id);
        return { id: row.id, exposure: JSON.parse(row.exposure) };
      }
      const res = this.db.prepare(
        "INSERT INTO tasks (client, root, client_pid, exposure, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
      ).run(key.client, key.root, key.clientPid, JSON.stringify(sortLabels(start)), now, now);
      const id = Number(res.lastInsertRowid);
      if (start.length) this.db.prepare("INSERT INTO exposure_events (task_id, ts, labels, source) VALUES (?, ?, ?, ?)")
        .run(id, now, JSON.stringify(sortLabels(start)), "start");
      return { id, exposure: sortLabels(start) };
    });
  }

  /** Call inside tx(). */
  exposure(taskId: number): Label[] {
    const row = this.db.prepare("SELECT exposure FROM tasks WHERE id = ?").get(taskId) as { exposure: string } | undefined;
    if (!row) throw new Error(`unknown task ${taskId}`);
    return JSON.parse(row.exposure);
  }

  /** Call inside tx(). Labels only ever grow. */
  addLabels(taskId: number, labels: Label[], source: string, now = Date.now()): Label[] {
    const merged = sortLabels([...new Set([...this.exposure(taskId), ...labels])]);
    this.db.prepare("UPDATE tasks SET exposure = ?, last_seen = ? WHERE id = ?").run(JSON.stringify(merged), now, taskId);
    this.db.prepare("INSERT INTO exposure_events (task_id, ts, labels, source) VALUES (?, ?, ?, ?)")
      .run(taskId, now, JSON.stringify(sortLabels(labels)), source);
    return merged;
  }

  exposureEvents(taskId: number): { ts: number; labels: Label[]; source: string }[] {
    return (this.db.prepare("SELECT ts, labels, source FROM exposure_events WHERE task_id = ? ORDER BY id").all(taskId) as any[])
      .map((r) => ({ ts: r.ts, labels: JSON.parse(r.labels), source: r.source }));
  }

  /** Call inside tx(). */
  taskGrants(taskId: number): { destination: string; kind: "dest" | "public" }[] {
    return this.db.prepare("SELECT destination, kind FROM task_grants WHERE task_id = ?").all(taskId) as any[];
  }

  addTaskGrants(taskId: number, destinations: string[], kind: "dest" | "public", now = Date.now()): void {
    const stmt = this.db.prepare("INSERT INTO task_grants (task_id, destination, kind, ts) VALUES (?, ?, ?, ?)");
    for (const d of destinations) stmt.run(taskId, d, kind, now);
  }

  record(r: {
    taskId: number | null; server: string; method: string; tool?: string; effect?: string; destinations: string[];
    exposure: Label[]; action: string; rule?: number; argsHash?: string; argKeys?: string[]; preview?: string;
  }, now = Date.now()): number {
    const res = this.db.prepare(
      `INSERT INTO records (task_id, ts, server, method, tool, effect, destinations, exposure, action, rule, args_hash, arg_keys, preview)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(r.taskId, now, r.server, r.method, r.tool ?? null, r.effect ?? null, JSON.stringify(r.destinations),
      JSON.stringify(r.exposure), r.action, r.rule ?? null, r.argsHash ?? null,
      r.argKeys ? JSON.stringify(r.argKeys) : null, r.preview ?? null);
    return Number(res.lastInsertRowid);
  }

  finish(recordId: number, outcome: string, ms: number): void {
    this.db.prepare("UPDATE records SET outcome = ?, ms = ? WHERE id = ?").run(outcome, ms, recordId);
  }

  records(filter: { taskId?: number; limit?: number } = {}): any[] {
    const rows = filter.taskId !== undefined
      ? this.db.prepare("SELECT * FROM records WHERE task_id = ? ORDER BY id DESC LIMIT ?").all(filter.taskId, filter.limit ?? 500)
      : this.db.prepare("SELECT * FROM records ORDER BY id DESC LIMIT ?").all(filter.limit ?? 500);
    return (rows as any[]).map((r) => ({
      ...r, destinations: JSON.parse(r.destinations), exposure: JSON.parse(r.exposure),
      arg_keys: r.arg_keys ? JSON.parse(r.arg_keys) : null,
    }));
  }

  /** Records the tool definition hash. A changed hash quarantines the tool until reviewed. */
  pin(server: string, tool: string, hash: string, def: string, now = Date.now()): Pin {
    return this.tx(() => {
      const cur = this.getPin(server, tool);
      if (!cur) {
        this.db.prepare("INSERT INTO pins (server, tool, hash, def, status, ts) VALUES (?, ?, ?, ?, 'ok', ?)")
          .run(server, tool, hash, def, now);
        return { hash, def, status: "ok", pendingHash: null, pendingDef: null };
      }
      if (cur.hash === hash) return cur;
      this.db.prepare("UPDATE pins SET status = 'quarantined', pending_hash = ?, pending_def = ?, ts = ? WHERE server = ? AND tool = ?")
        .run(hash, def, now, server, tool);
      return { ...cur, status: "quarantined", pendingHash: hash, pendingDef: def };
    });
  }

  getPin(server: string, tool: string): Pin | undefined {
    const r = this.db.prepare("SELECT hash, def, status, pending_hash, pending_def FROM pins WHERE server = ? AND tool = ?")
      .get(server, tool) as any;
    return r ? { hash: r.hash, def: r.def, status: r.status, pendingHash: r.pending_hash, pendingDef: r.pending_def } : undefined;
  }

  quarantined(server?: string): { server: string; tool: string; def: string; pendingDef: string; pendingHash: string }[] {
    const rows = server
      ? this.db.prepare("SELECT server, tool, def, pending_def, pending_hash FROM pins WHERE status = 'quarantined' AND server = ?").all(server)
      : this.db.prepare("SELECT server, tool, def, pending_def, pending_hash FROM pins WHERE status = 'quarantined'").all();
    return (rows as any[]).map((r) => ({ server: r.server, tool: r.tool, def: r.def, pendingDef: r.pending_def, pendingHash: r.pending_hash }));
  }

  /** Accept only the (tool, pending hash) pairs a person saw; a definition that changed since stays quarantined. */
  acceptPins(server: string, shown: { tool: string; hash: string | null }[], now = Date.now()): number {
    const stmt = this.db.prepare(
      "UPDATE pins SET hash = pending_hash, def = pending_def, status = 'ok', pending_hash = NULL, pending_def = NULL, ts = ? WHERE server = ? AND tool = ? AND status = 'quarantined' AND pending_hash = ?",
    );
    return this.tx(() => shown.reduce((n, p) => n + (p.hash ? Number(stmt.run(now, server, p.tool, p.hash).changes) : 0), 0));
  }

  snapshot(scope: string): { version: string; content: string } | undefined {
    return this.db.prepare("SELECT version, content FROM policy_snapshots WHERE scope = ? ORDER BY id DESC LIMIT 1")
      .get(scope) as any;
  }

  saveSnapshot(scope: string, version: string, content: string, now = Date.now()): void {
    this.db.prepare("INSERT INTO policy_snapshots (scope, version, content, confirmed_at) VALUES (?, ?, ?, ?)")
      .run(scope, version, content, now);
  }

  endTask(taskId: number): void {
    this.db.prepare("UPDATE tasks SET last_seen = 0 WHERE id = ?").run(taskId);
  }

  liveTasks(now = Date.now()): any[] {
    return this.db.prepare("SELECT * FROM tasks WHERE last_seen > ? ORDER BY last_seen DESC").all(now - TASK_IDLE_MS) as any[];
  }

  prune(now = Date.now()): void {
    this.db.prepare("DELETE FROM records WHERE ts < ?").run(now - RETENTION_MS);
  }

  purge(): void {
    this.db.exec("DELETE FROM records; DELETE FROM exposure_events WHERE source != 'start';");
  }

  close(): void { this.db.close(); }
}

/** Retry an operation that failed with SQLITE_BUSY ("database is locked") for up to 5 s, with jittered backoff. */
function retryLocked(fn: () => void, budgetMs = 5000): void {
  const deadline = Date.now() + budgetMs;
  for (let wait = 10; ; wait = Math.min(wait * 2, 200)) {
    try { return fn(); } catch (err) {
      if (!/locked|busy/i.test(String((err as Error)?.message)) || Date.now() > deadline) throw err;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, wait + Math.random() * wait);
    }
  }
}

export function sortLabels(labels: Label[]): Label[] {
  return [...new Set(labels)].sort() as Label[];
}
