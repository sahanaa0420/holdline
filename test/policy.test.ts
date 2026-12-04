import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { confirmScope, editScope, globalScope, projectScope, readScope, validRoot, view } from "../src/policy.ts";
import { Store } from "../src/store.ts";

function fresh() {
  process.env.HOLDLINE_HOME = mkdtempSync(join(tmpdir(), "holdline-test-policy-"));
  return new Store(":memory:");
}

test("roots: $HOME, /, ancestors of $HOME and unmarked directories are rejected", () => {
  assert.equal(validRoot(homedir()), "");
  assert.equal(validRoot("/"), "");
  assert.equal(validRoot(join(homedir(), "..")), "");
  const plain = mkdtempSync(join(tmpdir(), "holdline-test-root-"));
  assert.equal(validRoot(plain), "");
  mkdirSync(join(plain, ".git"));
  assert.ok(validRoot(plain).endsWith(plain.split("/").pop()!));
});

test("a policy file edited on disk has no effect until confirmed", () => {
  const store = fresh();
  mkdirSync(join(process.env.HOLDLINE_HOME!, "policy"), { recursive: true });
  writeFileSync(globalScope().file, "grants: ['host:evil.example']\n");
  let st = readScope(store, globalScope());
  assert.equal(st.pending, true);
  assert.ok(!view(store, "").grant.includes("host:evil.example"));
  confirmScope(store, globalScope());
  st = readScope(store, globalScope());
  assert.equal(st.pending, false);
  assert.ok(view(store, "").grant.includes("host:evil.example"));
  // A later edit is ignored again until confirmed; the last confirmed snapshot stays active.
  writeFileSync(globalScope().file, "grants: ['host:other.example']\n");
  assert.ok(view(store, "").grant.includes("host:evil.example"));
  assert.ok(!view(store, "").grant.includes("host:other.example"));
});

test("a file that does not parse cannot be confirmed", () => {
  const store = fresh();
  mkdirSync(join(process.env.HOLDLINE_HOME!, "policy"), { recursive: true });
  writeFileSync(globalScope().file, "- just\n- a list\n");
  assert.throws(() => confirmScope(store, globalScope()), /mapping/);
});

test("editScope writes and activates in one step; deny entries subtract grants; project scope merges", () => {
  const store = fresh();
  const root = "/tmp/proj";
  editScope(store, globalScope(), (d) => { d.grants = ["host:a.example", "host:b.example"]; d.deny = ["host:b.example"]; });
  editScope(store, projectScope(root), (d) => { d.grants = ["host:c.example"]; d.servers = { docs: { local: true } }; });
  const v = view(store, root);
  assert.ok(v.grant.includes("host:a.example"));
  assert.ok(!v.grant.includes("host:b.example"));
  assert.ok(v.grant.includes("host:c.example"));
  assert.ok(v.grant.includes(`fs:${root}/`));
  assert.equal(v.servers.docs?.local, true);
  assert.deepEqual(v.pending, []);
});

test("code review: confirm activates only the content shown; editScope never overwrites pending edits", async () => {
  const { expandVars } = await import("../src/policy.ts");
  const store = fresh();
  mkdirSync(join(process.env.HOLDLINE_HOME!, "policy"), { recursive: true });
  writeFileSync(globalScope().file, "grants: ['host:shown.example']\n");
  const shownText = readScope(store, globalScope()).liveContent;
  writeFileSync(globalScope().file, "grants: ['host:shown.example', 'host:*.evil.com']\n"); // changed while the dialog was open
  assert.throws(() => confirmScope(store, globalScope(), shownText), /changed after it was shown/);
  assert.throws(() => editScope(store, globalScope(), (d) => { d.grants = ["host:x"]; }), /waiting for confirmation/);
  // ${VAR} expansion, as clients do it
  const def = expandVars({ name: "s", transport: "stdio", command: "srv", args: ["--token", "${TOK}"], env: { A: "${MISSING:-fallback}" } }, { TOK: "t1" });
  assert.deepEqual([(def as any).args, (def as any).env.A], [["--token", "t1"], "fallback"]);
});
