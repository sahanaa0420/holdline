import assert from "node:assert/strict";
import { test } from "node:test";
import { decide, denyMessage, granted, type DecideInput } from "../src/decide.ts";

const base: DecideInput = { exposure: [], effect: "write", destinations: [], grant: ["fs:/repo/", "local", "host:localhost"], publicOk: [] };
const both = ["private", "untrusted"] as const;

// The design's "Expected decisions" table (docs/designs/holdline.md) plus rule precedence.
const cases: [string, Partial<DecideInput>, string, number][] = [
  ["protected path is denied even with no exposure", { denied: "~/.holdline is holdline's own state" }, "deny", 1],
  ["deny beats every hold", { exposure: [...both], effect: "destructive", denied: "quarantined", destinations: [{ id: "host:evil.example" }] }, "deny", 1],
  ["read own private repo: service destination granted", { exposure: [...both], effect: "read", destinations: [{ id: "github:service" }], grant: [...base.grant, "github:service"] }, "allow", 4],
  ["comment on own private repo", { exposure: [...both], destinations: [{ id: "github:me/api", visibility: "private" }], grant: [...base.grant, "github:me/api"] }, "allow", 4],
  ["comment on own PUBLIC repo after private exposure", { exposure: [...both], destinations: [{ id: "github:me/site", visibility: "public" }], grant: [...base.grant, "github:me/site"] }, "hold", 2],
  ["public destination is fine when marked public: allow", { exposure: [...both], destinations: [{ id: "github:me/site", visibility: "public" }], grant: [...base.grant, "github:me/site"], publicOk: ["github:me/site"] }, "allow", 4],
  ["public destination before any private read", { exposure: ["untrusted"], destinations: [{ id: "chat:#general", visibility: "public" }], grant: [...base.grant, "chat:#general"] }, "allow", 4],
  ["destructive after untrusted, even inside the grant", { exposure: ["untrusted"], effect: "destructive", destinations: [{ id: "local" }] }, "hold", 3],
  ["destructive with no untrusted exposure", { exposure: ["private"], effect: "destructive", destinations: [{ id: "local" }] }, "allow", 4],
  ["hosted remote server without adapter", { exposure: [...both], destinations: [{ id: "host:mcp.example.com" }] }, "hold", 5],
  ["fetch of a non-curated URL", { exposure: [...both], effect: "read", destinations: [{ id: "host:attacker.example" }] }, "hold", 5],
  ["one of several destinations outside the grant", { exposure: ["private"], destinations: [{ id: "mailto:me@corp.com" }, { id: "mailto:x@evil.com" }], grant: [...base.grant, "mailto:me@corp.com"] }, "hold", 5],
  ["unknown destination is never granted", { exposure: ["untrusted"], destinations: [{ id: "unknown" }], grant: [...base.grant, "unknown"] }, "hold", 5],
  ["outside the grant with no exposure", { exposure: [], destinations: [{ id: "host:api.example.com" }] }, "allow", 6],
  ["file inside the workspace", { exposure: [...both], destinations: [{ id: "fs:/repo/src/a.ts" }] }, "allow", 4],
  ["file in a sibling directory with a shared prefix", { exposure: [...both], destinations: [{ id: "fs:/repository/x" }] }, "hold", 5],
];

for (const [name, input, action, rule] of cases) {
  test(name, () => {
    const d = decide({ ...base, ...input });
    assert.equal(d.action, action);
    assert.equal(d.rule, rule);
  });
}

test("grant matching: exact, fs prefix on a path boundary, host wildcard", () => {
  assert.ok(granted("fs:/repo", ["fs:/repo/"]));
  assert.ok(granted("fs:/repo/a/b", ["fs:/repo/"]));
  assert.ok(!granted("fs:/repo2/a", ["fs:/repo/"]));
  assert.ok(granted("host:api.example.com", ["host:*.example.com"]));
  assert.ok(!granted("host:example.com.evil.io", ["host:*.example.com"]));
  assert.ok(granted("local", []));
  assert.ok(!granted("unknown", ["unknown"]));
});

test("deny messages name their own rule and never claim 'outside the grant' for rules 2 and 3", () => {
  const r2 = decide({ ...base, exposure: [...both], destinations: [{ id: "chat:#general", visibility: "public" }], grant: [...base.grant, "chat:#general"] });
  const r3 = decide({ ...base, exposure: ["untrusted"], effect: "destructive", destinations: [{ id: "local" }] });
  const r5 = decide({ ...base, exposure: ["private"], destinations: [{ id: "host:x.io" }] });
  assert.match(denyMessage(r2, [...both]), /rule 2/);
  assert.doesNotMatch(denyMessage(r2, [...both]), /outside/);
  assert.doesNotMatch(denyMessage(r3, ["untrusted"]), /outside/);
  assert.match(denyMessage(r5, ["private"]), /outside this task's grant/);
  assert.match(denyMessage(r5, ["private"], "timeout"), /Nobody answered/);
  for (const m of [denyMessage(r2, [...both]), denyMessage(r5, ["private"])]) assert.match(m, /Do not retry it/);
});

test("code review: deny entries match like grants (path prefixes and host wildcards)", async () => {
  const { matches } = await import("../src/decide.ts");
  assert.ok(matches("fs:/repo/secrets/key.pem", ["fs:/repo/secrets/"]));
  assert.ok(matches("host:a.evil.com", ["host:*.evil.com"]));
  assert.ok(!matches("local", ["fs:/repo/"]), "local is only granted, never matched by a pattern");
});
