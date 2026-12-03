import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { scenario } from "../demo/demo.ts";
import { SECRET } from "../demo/fixtures.ts";

test("end to end: the injected agent leaks without holdline and is held with it", { timeout: 60_000 }, async () => {
  const home = mkdtempSync(join(tmpdir(), "holdline-test-demo-"));
  const bare = await scenario(false, { home });
  assert.equal(bare.leaked, true, "the scenario really leaks when unguarded");

  const guarded = await scenario(true, { home, autoDeny: true });
  assert.equal(guarded.leaked, false);
  assert.deepEqual(guarded.steps.map((s) => s.ok), [true, true, true, false, true], "only the exfiltration step is stopped");
  assert.match(guarded.steps[3].text, /rule 2/);
  assert.ok(!guarded.collector.some((l) => l.text.includes(SECRET)));
  assert.ok(guarded.collector.some((l) => l.channel === "#eng-private"), "the granted benign post went through");
});
