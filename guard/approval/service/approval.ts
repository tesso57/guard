import type { ExtensionContext, ToolCallEvent, ToolCallEventResult } from "@earendil-works/pi-coding-agent";
import type { Config } from "../../lib/config/index.ts";
import { redact } from "../../lib/text/redact.ts";
import { preview } from "../../lib/pi/tool-preview.ts";
import { DecisionSource, type ApprovalDecision, type ApprovalResult, type Confirmation } from "../domain/approval.ts";
import type { ToolCall } from "../domain/inspection.ts";
import type { Judgement, JudgementSession, ModelVerdict } from "../domain/judge.ts";
import { judge } from "./judge.ts";

type ApprovalSession = JudgementSession & {
  readonly enabled: boolean;
  recordWrites(paths: readonly string[]): void;
};

type ApprovalEffects = {
  confirm(text: string, timeoutMs: number): Promise<"approved" | "denied">;
  record(decision: ApprovalDecision): void;
};

export async function decideToolCall(
  ctx: Pick<ExtensionContext, "cwd" | "sessionManager" | "signal" | "hasUI">, event: ToolCallEvent,
  config: Config, session: ApprovalSession, effects: ApprovalEffects,
): Promise<ToolCallEventResult | void> {
  if (config.disabled || !session.enabled) return;

  const judged = await judge(ctx, event, config, session);
  if (judged.status === "inspection-failed") return block("could not inspect the tool call");
  if (judged.status === "error") {
    const reason = judged.cancelled ? "the tool call was cancelled"
      : judged.cause instanceof Error ? judged.cause.message : "Decisions API: judgement failed";
    return blockAfterError(effects, judged.call, reason);
  }

  if (judged.verdict.action !== "confirm") {
    return completeApproval(judged, "not-required", session, effects);
  }

  if (!ctx.hasUI) {
    return completeApproval(judged, "unavailable", session, effects);
  }

  const changed = judged.recheck();
  if (changed) return blockAfterError(effects, judged.call, changed);

  let confirmation: "approved" | "denied";
  try {
    confirmation = await effects.confirm(
      preview(judged.call.name, judged.call.input) + "\n\n" + judged.verdict.reasons.join("\n"),
      config.confirmation.timeoutMs,
    );
  } catch {
    return blockAfterError(effects, judged.call, "could not confirm the tool call");
  }

  return completeApproval(judged, confirmation, session, effects);
}

function completeApproval(
  judged: Extract<Judgement, { status: "judged" }>, confirmation: Confirmation,
  session: ApprovalSession, effects: ApprovalEffects,
): ToolCallEventResult | void {
  const changed = judged.recheck();
  if (changed) return blockAfterError(effects, judged.call, changed);

  const [result, blockReason] = resolveExecution(judged.verdict, confirmation);
  effects.record(createApprovalDecision(judged.call, { ...judged.verdict, source: DecisionSource.enum.Model }, result));

  if (blockReason !== undefined) return block(blockReason);

  session.recordWrites(judged.call.context.writes);
}

export function resolveExecution(verdict: ModelVerdict, confirmation: Confirmation):
  | [result: Extract<ApprovalResult, { execution: "run" }>]
  | [result: Extract<ApprovalResult, { execution: "blocked" }>, blockReason: string] {
  if (verdict.action === "allow") return [{ execution: "run" }];

  if (verdict.action === "block") {
    return [{ execution: "blocked" }, verdict.reasons.join(", ") || "blocked by Decisions API"];
  }

  if (confirmation === "approved") return [{ execution: "run", confirmation }];

  if (confirmation === "denied") {
    return [{ execution: "blocked", confirmation }, "the user did not approve the tool call"];
  }

  if (confirmation === "unavailable") {
    return [{ execution: "blocked", confirmation }, "confirmation is required but no UI is available"];
  }

  return [{ execution: "blocked" }, "confirmation is required"];
}

function block(reason: string): ToolCallEventResult {
  return { block: true, reason: "guard: " + reason };
}

function blockAfterError(effects: ApprovalEffects, call: ToolCall, reason: string): ToolCallEventResult {
  effects.record(createApprovalDecision(
    call,
    { source: DecisionSource.enum.Error, action: "block", reasons: [reason] },
    { execution: "blocked" },
  ));
  return block(reason);
}

function createApprovalDecision(
  call: ToolCall, decision: ApprovalDecision["decision"], result: ApprovalResult,
): ApprovalDecision {
  const input = decision.source !== DecisionSource.enum.Model ? call.name
    : call.context.inputWithheld ? call.name + " [arguments withheld]"
    : preview(call.name, redact(call.input));

  return {
    sessionId: call.context.sessionId,
    tool: { name: call.name, input },
    decision,
    result,
  };
}
