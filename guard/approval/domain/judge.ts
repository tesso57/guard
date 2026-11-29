import { z } from "zod";
import type { ToolCall } from "./inspection.ts";

export const RiskScore = z.number().min(0).max(4).brand<"RiskScore">();
export type RiskScore = z.infer<typeof RiskScore>;

export function parseRiskScore(value: unknown): RiskScore | undefined {
  const parsed = RiskScore.safeParse(value);
  if (parsed.success) return parsed.data;
}

export type ModelVerdict = {
  action: "allow" | "confirm" | "block";
  reasons: string[];
  risk?: RiskScore;
};

export type JudgementSession = {
  readonly generation: number;
  readonly touched: ReadonlySet<string>;
};

export type Judgement =
  | { status: "inspection-failed"; cause: unknown }
  | { status: "error"; call: ToolCall; cause: unknown; cancelled: boolean }
  | {
    status: "judged";
    readonly call: ToolCall;
    readonly verdict: ModelVerdict;
    recheck(): string | undefined;
  };
