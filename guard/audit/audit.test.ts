import assert from "node:assert/strict";
import test from "node:test";
import { AuditRecord } from "./audit.ts";

test("audit record schema checks the session, date, risk, and confirmation", () => {
  const record = {
    sessionId: "test-session",
    recordedAt: new Date("2026-01-01T00:00:00.000Z"),
    tool: { name: "bash", input: "printf hello" },
    decision: { action: "confirm", source: "model", reasons: ["fixture"], risk: 2.25 },
    result: { execution: "run", confirmation: "approved" },
  };
  assert.deepEqual(AuditRecord.parse(record), record);
  for (const invalid of [
    { ...record, sessionId: "" },
    { ...record, recordedAt: record.recordedAt.toISOString() },
    { ...record, decision: { ...record.decision, risk: 5 } },
    { ...record, result: { execution: "blocked", confirmation: "approved" } },
  ]) assert.equal(AuditRecord.safeParse(invalid).success, false);
});
