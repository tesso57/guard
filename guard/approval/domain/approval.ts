import { z } from "zod";
import { RiskScore } from "./judge.ts";

export type Confirmation = "not-required" | "unavailable" | "approved" | "denied";

/** ユーザー確認を経たかどうかを含む、Pi に返す実行可否。 */
const ApprovalResult = z.discriminatedUnion("execution", [
  z.object({
    execution: z.literal("run"),
    confirmation: z.literal("approved").optional(),
  }),
  z.object({
    execution: z.literal("blocked"),
    confirmation: z.enum(["denied", "unavailable"]).optional(),
  }),
]);
export type ApprovalResult = z.infer<typeof ApprovalResult>;

export const DecisionSource = z.enum({ Model: "model", Error: "error" });

/** 一件のツール呼び出しに対して Guard が確定した実行可否と、その根拠。 */
export const ApprovalDecision = z.object({
  sessionId: z.string().min(1),
  tool: z.object({
    name: z.string(),
    /** ツール入力の表示用文字列。 */
    input: z.string(),
  }),
  /** 実行可否の元になった判定、または判定を使えなかった理由。 */
  decision: z.object({
    action: z.enum(["allow", "confirm", "block"]),
    source: DecisionSource,
    reasons: z.array(z.string()).readonly(),
    risk: RiskScore.optional(),
  }),
  result: ApprovalResult,
});
export type ApprovalDecision = z.infer<typeof ApprovalDecision>;
