import type { ApprovalDecision } from "../approval/domain/approval.ts";
import { append, head } from "./adapter.ts";

export function createAuditService() {
  let logAvailable = true;

  function record(decision: ApprovalDecision): string | undefined {
    const available = append({ ...decision, recordedAt: new Date() });
    if (available === logAvailable) return;

    logAvailable = available;
    return available ? "guard: audit logging recovered; some decisions may be missing" : "guard: audit log unavailable";
  }

  return { record, head };
}
