import assert from "node:assert/strict";
import test from "node:test";
import { resolveExecution } from "./approval.ts";

test("a confirm verdict requires approval even when no confirmation was requested", () => {
  assert.deepEqual(resolveExecution({ action: "confirm", reasons: [] }, "not-required"), [
    { execution: "blocked" },
    "confirmation is required",
  ]);
});
