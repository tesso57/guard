import assert from "node:assert/strict";
import test from "node:test";
import { parseGuardCommand } from "./command.ts";

test("Guard commands preserve the Bash input and validate their operands", () => {
  const command = "printf '%s' 'two  words'\necho done";
  assert.deepEqual(parseGuardCommand("  check   " + command + "  "), { name: "check", command });
  assert.deepEqual(parseGuardCommand("log"), { name: "log", limit: 15 });
  assert.deepEqual(parseGuardCommand("log 1000"), { name: "log", limit: 1000 });
  assert.deepEqual(parseGuardCommand("log 1001"), { name: "usage", message: "usage: /guard log [1..1000]" });
  assert.deepEqual(parseGuardCommand("reload extra").name, "usage");
});
