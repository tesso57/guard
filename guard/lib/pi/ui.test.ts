import assert from "node:assert/strict";
import test from "node:test";
import { askForApproval } from "./ui.ts";
import { createMockPi } from "./mock-pi.fixture.ts";

test("confirmation applies only to the call shown in the dialog", async () => {
  const mock = createMockPi({ select: ["Allow (this time only)", "Deny", undefined, "unexpected"] });
  const decisions = [];
  for (let i = 0; i < 4; i++) decisions.push(await askForApproval(mock.context, "read src/app.ts", 5_000));
  assert.deepEqual(decisions, ["approved", "denied", "denied", "denied"]);
  assert.deepEqual(mock.dialogs[0], { kind: "select", title: "read src/app.ts", options: ["Allow (this time only)", "Deny"] });
});
