import { createHash } from "node:crypto";
import type { ExtensionContext, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import type { Config } from "../../lib/config/index.ts";
import { readContext } from "../adapter/inspection.ts";
import { MAX_ATTACHED_FILES, ToolCallDataSchema, type ToolCall, type ToolCallData } from "../domain/inspection.ts";
import { fromPiEvent } from "../model/inspection.ts";

function stableHash(v: unknown): string {
  const norm = (x: unknown): unknown => {
    if (Array.isArray(x)) return x.map(norm);
    if (!x || typeof x !== "object") return x;
    const fields = x as Record<string, unknown>;
    return Object.fromEntries(Object.keys(fields).sort().map(key => [key, norm(fields[key])]));
  };
  return createHash("sha256").update(JSON.stringify(norm(v))).digest("hex");
}

export function inspectCall(
  ctx: Pick<ExtensionContext, "cwd" | "sessionManager">, callOrEvent: ToolCallData | ToolCallEvent,
  cfg: Pick<Config, "context">, touched: ReadonlySet<string>,
): ToolCall {
  const call = "toolCallId" in callOrEvent
    ? ToolCallDataSchema.parse(fromPiEvent(callOrEvent))
    : { id: callOrEvent.id, name: callOrEvent.name, input: callOrEvent.input };
  const sessionId = ctx.sessionManager.getSessionId();
  const sessionDir = ctx.sessionManager.getSessionDir();
  if (typeof sessionId !== "string" || !sessionId || typeof sessionDir !== "string") throw new Error("invalid session context");

  const { context, execution, writes } = readContext(ctx, call, cfg, sessionDir, touched, MAX_ATTACHED_FILES);
  const executionSettings = [...new Set(execution.environment.flatMap(([name]) => {
    if (/^path$/i.test(name)) return [];
    if (/^bash_func_/i.test(name)) return ["imported Bash function"];
    if (/^(ld|dyld)_/i.test(name)) return ["dynamic loader settings"];
    return [name.toUpperCase()];
  }))];
  return {
    ...call,
    context: {
      ...context,
      sessionId,
      executionSettings,
      fingerprint: stableHash([sessionId, sessionDir, context, execution]),
      writes,
    },
  };
}
