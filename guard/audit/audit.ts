import { z } from "zod";
import { ApprovalDecision } from "../approval/domain/approval.ts";

export const AuditRecord = ApprovalDecision.extend({
  recordedAt: z.date(),
});
export type AuditRecord = z.infer<typeof AuditRecord>;
