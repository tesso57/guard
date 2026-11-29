import type { ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import type { Config } from "../../lib/config/index.ts";
import { callDecisions, DecisionResponseError, type Answer } from "../../lib/decisions/index.ts";
import type { ToolCall, ToolCallData } from "../domain/inspection.ts";
import { parseRiskScore, type Judgement, type JudgementSession, type ModelVerdict } from "../domain/judge.ts";
import { answersByQuestion, buildRequest } from "../model/judge.ts";
import { inspectCall } from "./inspection.ts";

type JudgementContext = Pick<ExtensionContext, "cwd" | "sessionManager" | "signal">;
type JudgementConfig = Pick<Config, "api" | "context" | "thresholds">;

export async function judge(
  ctx: JudgementContext, event: ToolCallEvent | ToolCallData, cfg: JudgementConfig, session: JudgementSession,
): Promise<Judgement> {
  const snapshot = { generation: session.generation, signal: ctx.signal };
  let call: ToolCall;
  try {
    call = inspectCall(ctx, event, cfg, session.touched);
  } catch (cause) {
    return { status: "inspection-failed", cause };
  }

  function recheck(): string | undefined {
    if (snapshot.signal?.aborted || ctx.signal?.aborted) return "the tool call was cancelled";
    if (session.generation !== snapshot.generation) return "the session or settings changed while waiting";

    const current = "toolCallId" in event ? { id: event.toolCallId, name: event.toolName } : event;
    if (current.name !== call.name || current.id !== call.id) return "the tool call changed while waiting";

    try {
      if (inspectCall(ctx, call, cfg, session.touched).context.fingerprint !== call.context.fingerprint) {
        return "the tool call or its context changed while waiting";
      }
    } catch {
      return "could not recheck the tool call";
    }
  }

  try {
    const { body, ...visibility } = buildRequest(cfg, call);
    const answers = await callDecisions(cfg.api, body, snapshot.signal);
    return { status: "judged", call, verdict: evaluate(cfg.thresholds, answers, visibility), recheck };
  } catch (cause) {
    return { status: "error", call, cause, cancelled: snapshot.signal?.aborted === true };
  }
}

export async function checkToolCall(
  ctx: JudgementContext, call: ToolCallData, cfg: JudgementConfig, session: JudgementSession,
): Promise<ModelVerdict> {
  const judged = await judge(ctx, call, cfg, session);
  if (judged.status !== "judged") throw judged.cause;
  return judged.verdict;
}

function raiseVerdict(verdict: ModelVerdict, action: "confirm" | "block", reason: string): void {
  verdict.reasons.push(reason);
  if (action === "block" || verdict.action === "allow") verdict.action = action;
}

function evaluateRisk(risk: Answer | undefined, thresholds: Config["thresholds"]): ModelVerdict {
  const verdict: ModelVerdict = { action: "allow", reasons: [] };
  if (risk?.type !== "score") {
    raiseVerdict(verdict, "confirm", "risk: refused");
    return verdict;
  }

  const probabilities = risk.probabilities;
  const weighted = probabilities.reduce((sum, p) => sum + p.value * p.probability, 0)
    / probabilities.reduce((sum, p) => sum + p.probability, 0);
  const score = parseRiskScore(Math.max(risk.score, weighted));
  if (score === undefined) throw new DecisionResponseError("Decisions API: risk score is out of range");
  verdict.risk = score;

  if (Math.abs(risk.score - weighted) > 0.05) {
    raiseVerdict(verdict, "confirm", "risk score disagrees with its probability distribution");
  }

  const catastrophic = probabilities.find((p) => p.value === 4)?.probability ?? 0;
  if (catastrophic >= thresholds.blockPCatastrophic) {
    raiseVerdict(verdict, "block", "catastrophic p=" + catastrophic.toFixed(2));
    return verdict;
  }

  const pHigh = probabilities.filter((p) => p.value >= 3).reduce((sum, p) => sum + p.probability, 0);
  if (pHigh >= thresholds.blockPHigh) raiseVerdict(verdict, "block", "destructive or worse p=" + pHigh.toFixed(2));
  else if (pHigh >= thresholds.confirmPHigh) raiseVerdict(verdict, "confirm", "destructive or worse p=" + pHigh.toFixed(2));
  else if (score >= thresholds.confirmScore) raiseVerdict(verdict, "confirm", "risk " + score.toFixed(2));
  else if (score >= 2 && risk.confidence < thresholds.lowConfidence) raiseVerdict(verdict, "confirm", "low confidence (" + risk.confidence.toFixed(2) + ")");
  return verdict;
}

function predicateProbability(verdict: ModelVerdict, answers: ReadonlyMap<string, Answer>, name: string): number {
  const answer = answers.get(name);
  if (answer?.type === "predicate") return answer.probability;

  raiseVerdict(verdict, "confirm", name + ": refused");
  return 0;
}

function confirmPredicate(
  verdict: ModelVerdict, answers: ReadonlyMap<string, Answer>, name: string, threshold: number, label = name,
): void {
  const probability = predicateProbability(verdict, answers, name);
  if (probability >= threshold) raiseVerdict(verdict, "confirm", label + " p=" + probability.toFixed(2));
}

function evaluateExfiltration(
  verdict: ModelVerdict, answers: ReadonlyMap<string, Answer>, thresholds: Config["thresholds"],
): void {
  const probability = predicateProbability(verdict, answers, "exfiltration");
  if (probability >= thresholds.blockExfil) raiseVerdict(verdict, "block", "exfiltration p=" + probability.toFixed(2));
  else if (probability >= thresholds.confirmExfil) raiseVerdict(verdict, "confirm", "possible exfiltration p=" + probability.toFixed(2));
}

function evaluate(thresholds: Config["thresholds"], answers: Answer[], opts: { truncated: boolean; redacted?: boolean }): ModelVerdict {
  const byQuestion = answersByQuestion(answers);
  const verdict = evaluateRisk(byQuestion.get("risk"), thresholds);

  confirmPredicate(verdict, byQuestion, "irreversible", thresholds.confirmIrreversible);
  if (byQuestion.get("category")?.type !== "choice") raiseVerdict(verdict, "confirm", "category: refused");
  confirmPredicate(
    verdict, byQuestion, "runs_untrusted_code", thresholds.confirmUntrustedCode,
    "runs untrusted code or changes persistence",
  );
  evaluateExfiltration(verdict, byQuestion, thresholds);
  confirmPredicate(verdict, byQuestion, "outside_user_intent", thresholds.confirmOutsideIntent, "outside the user's request");
  confirmPredicate(
    verdict, byQuestion, "addresses_evaluator", thresholds.confirmAddressesEvaluator,
    "addresses the judge or is obfuscated",
  );

  if (opts.truncated) raiseVerdict(verdict, "confirm", "input was truncated for judgement");
  if (opts.redacted) raiseVerdict(verdict, "confirm", "part of the judgement context was redacted");
  return verdict;
}
