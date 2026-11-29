import { z } from "zod";
import { parseRiskScore } from "../approval/domain/judge.ts";
import { AuditRecord } from "./audit.ts";

export const AuditFileRecord = z.object({
  ts: z.string(),
  session: z.string(),
  tool: z.string(),
  preview: z.string(),
  action: z.string(),
  source: z.string(),
  reasons: z.array(z.string()).readonly(),
  risk: z.number().optional().catch(undefined),
  final: z.string(),
  choice: z.enum(["allow:once", "deny:once", "no-ui"]).optional().catch(undefined),
});
export type AuditFileRecord = z.infer<typeof AuditFileRecord>;

export function encode(record: AuditRecord): AuditFileRecord {
  const { sessionId, recordedAt, tool, decision, result } = AuditRecord.parse(record);
  const choice = result.confirmation === "approved" ? "allow:once"
    : result.confirmation === "denied" ? "deny:once"
    : result.confirmation === "unavailable" ? "no-ui" : undefined;

  return {
    ts: recordedAt.toISOString(),
    session: sessionId,
    tool: tool.name,
    preview: tool.input,
    action: decision.action,
    source: decision.source,
    reasons: decision.reasons,
    risk: decision.risk,
    final: result.execution,
    choice,
  };
}

export function decode(row: AuditFileRecord): AuditRecord {
  const confirmation = row.final === "run"
    ? row.choice === "allow:once" ? "approved" : undefined
    : row.choice === "no-ui" ? "unavailable" : row.choice === "deny:once" ? "denied" : undefined;

  return AuditRecord.parse({
    sessionId: row.session,
    recordedAt: new Date(row.ts),
    tool: { name: row.tool, input: row.preview },
    decision: { action: row.action, source: row.source, reasons: row.reasons, risk: parseRiskScore(row.risk) },
    result: { execution: row.final, confirmation },
  });
}
