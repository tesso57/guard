import assert from "node:assert/strict";
import test from "node:test";
import { createMockPi } from "./mock-pi.fixture.ts";
import { createSessionState } from "./session.ts";

test("Guard instances own their session state and can restore the latest setting from Pi", () => {
  const { pi, sessionManager } = createMockPi();
  const active = createSessionState(pi);
  const other = createSessionState(createMockPi().pi);
  const generation = active.generation;

  active.recordWrites(["report.txt", "report.txt"]);
  active.setEnabled(false);

  assert.equal(active.enabled, false);
  assert.equal(active.generation, generation + 1);
  assert.deepEqual([...active.touched], ["report.txt"]);
  assert.equal(other.enabled, true);
  assert.equal(other.generation, generation);
  assert.equal(other.touched.size, 0);

  const saved = sessionManager.getBranch().at(-1);
  assert.ok(saved?.type === "custom");
  assert.equal(saved.customType, "guard-state");
  assert.deepEqual(saved.data, { enabled: false });

  other.restore(sessionManager);
  assert.equal(other.enabled, false);
  assert.equal(other.generation, generation + 1);

  active.setEnabled(true);
  other.restore(sessionManager);
  assert.equal(other.enabled, true);
  active.clearTouched();
  assert.equal(active.touched.size, 0);
});
