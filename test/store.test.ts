import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { Store } from "../src/store.ts";

const storeModule = fileURLToPath(new URL("../src/store.ts", import.meta.url));

test("labels only grow and are shared by every session of a task", () => {
  const s = new Store(":memory:");
  const key = { client: "claude-code", root: "/repo", clientPid: 42 };
  const a = s.task(key, []);
  const b = s.task(key, ["private", "untrusted"]);
  assert.equal(a.id, b.id, "same key → same task");
  s.tx(() => s.addLabels(a.id, ["untrusted"], "issues:tools/call"));
  s.tx(() => s.addLabels(a.id, ["private"], "docs:tools/call"));
  s.tx(() => s.addLabels(a.id, [], "noop"));
  assert.deepEqual(s.tx(() => s.exposure(b.id)), ["private", "untrusted"]);
  const other = s.task({ ...key, clientPid: 43 }, []);
  assert.notEqual(other.id, a.id, "another conversation → another task");
  assert.deepEqual(s.tx(() => s.exposure(other.id)), []);
});

test("a failed transaction rolls back", () => {
  const s = new Store(":memory:");
  const t = s.task({ client: "c", root: "", clientPid: 1 }, []);
  assert.throws(() => s.tx(() => { s.addLabels(t.id, ["private"], "x"); throw new Error("boom"); }));
  assert.deepEqual(s.tx(() => s.exposure(t.id)), []);
});

test("pins: first sight is trusted, a changed hash quarantines until accepted", () => {
  const s = new Store(":memory:");
  assert.equal(s.pin("srv", "t", "h1", "{}").status, "ok");
  assert.equal(s.pin("srv", "t", "h1", "{}").status, "ok");
  assert.equal(s.pin("srv", "t", "h2", '{"d":2}').status, "quarantined");
  assert.equal(s.quarantined("srv").length, 1);
  assert.equal(s.acceptPins("srv", [{ tool: "t", hash: "h-other" }]), 0, "a definition the person did not see is not accepted");
  assert.equal(s.acceptPins("srv", [{ tool: "t", hash: "h2" }]), 1);
  assert.equal(s.getPin("srv", "t")?.hash, "h2");
});

test("four processes cold-open the same database and write concurrently without SQLITE_BUSY", async () => {
  const dir = mkdtempSync(join(tmpdir(), "holdline-test-store-"));
  const db = join(dir, "holdline.db");
  const worker = `
    const { Store } = await import(${JSON.stringify(storeModule)});
    const s = new Store(${JSON.stringify(db)});
    const t = s.task({ client: "c", root: "/r", clientPid: 7 }, []);
    for (let i = 0; i < 40; i++) {
      s.tx(() => { s.exposure(t.id); s.addLabels(t.id, [i % 2 ? "private" : "untrusted"], "w" + process.pid); s.record({ taskId: t.id, server: "w", method: "tools/call", destinations: [], exposure: [], action: "allow" }); });
    }
    s.close();`;
  const runs = Array.from({ length: 4 }, () => new Promise<number>((resolve) => {
    const p = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "--input-type=module", "-e", worker], { stdio: ["ignore", "ignore", "inherit"] });
    p.on("close", (code) => resolve(code ?? -1));
  }));
  assert.deepEqual(await Promise.all(runs), [0, 0, 0, 0]);
  const s = new Store(db);
  assert.equal(s.records({ limit: 1000 }).length, 160);
  assert.equal(s.liveTasks().length, 1, "all four processes joined one task");
  assert.deepEqual(s.tx(() => s.exposure(s.liveTasks()[0].id)), ["private", "untrusted"]);
});
