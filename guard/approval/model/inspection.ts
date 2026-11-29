import { createHash } from "node:crypto";
import { types as utilTypes } from "node:util";
import type { ToolCall as PiToolCall } from "@earendil-works/pi-ai";
import type { CustomEntry, CustomMessageEntry, SessionEntry, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import type { Config } from "../../lib/config/index.ts";
import type { AskAnswer, Inspection, ToolCallData } from "../domain/inspection.ts";

export function fromPiEvent(event: ToolCallEvent): { id: string; name: string; input: ToolCallEvent["input"] } {
  return { id: event.toolCallId, name: event.toolName, input: copyToolInput(event.input) };
}

function fromPiHistory(call: PiToolCall): ToolCallData {
  return { id: call.id, name: call.name, input: call.arguments };
}

function copyToolInput<T>(input: T): T {
  const ancestors = new WeakSet<object>();
  let remaining = 100_000;
  const visit = (value: unknown): void => {
    if (--remaining < 0) throw new Error("tool input is too complex");
    if (value === null || typeof value === "string" || typeof value === "boolean") return;
    if (typeof value === "number" && Number.isFinite(value) && !Object.is(value, -0)) return;
    if (typeof value !== "object") throw new Error("tool input is not JSON data");
    if (utilTypes.isProxy(value)) throw new Error("tool input contains a proxy");
    const array = Array.isArray(value);
    const prototype = Object.getPrototypeOf(value);
    if (array && prototype !== Array.prototype) throw new Error("tool input is not a plain array");
    if (!array && prototype !== Object.prototype && prototype !== null) throw new Error("tool input is not a plain object");
    if (ancestors.has(value)) throw new Error("tool input contains a cycle");
    ancestors.add(value);
    try {
      if (array && value.length > remaining) throw new Error("tool input is too complex");
      const keys = Reflect.ownKeys(value);
      if (keys.length - (array ? 1 : 0) > remaining) throw new Error("tool input is too complex");
      if (array && keys.length !== value.length + 1) throw new Error("tool input contains a sparse array or extra properties");
      for (const key of keys) {
        if (typeof key !== "string") throw new Error("tool input contains symbol keys");
        if (array && key === "length") continue;
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!descriptor || !descriptor.enumerable || !("value" in descriptor) || (array && (!/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length))) throw new Error("tool input has unsupported properties");
        visit(descriptor.value);
      }
    } finally { ancestors.delete(value); }
  };
  visit(input);
  return structuredClone(input);
}

type Entry = Pick<CustomEntry, "type" | "customType" | "data"> |
  Pick<CustomMessageEntry, "type" | "customType" | "details" | "display" | "content">;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validId(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

// The first linked receipt in the selected branch closes a question, even for
// dismissals and responses that fail verification.
function readAskAnswers(): (entry: Entry) => AskAnswer | undefined {
  const questions = new Map<number, string | null>();
  const attempts = new Map<string, { id: number; digest: unknown } | null>();
  return entry => {
    if (entry.type === "custom") {
      if (entry.customType !== "ask-user-state-v1" || !record(entry.data)) return;
      const data = entry.data;
      if (data.kind === "question" && record(data.question)) {
        const { id, question, options } = data.question;
        if (!validId(id)) return;
        const valid = typeof question === "string" && !!question.trim() && Array.isArray(options)
          && options.length >= 2 && options.length <= 6 && options.every(o => typeof o === "string" && o.trim())
          && new Set(options.map(o => o.trim())).size === options.length;
        questions.set(id, valid && !questions.has(id) ? question : null);
      } else if (data.kind === "attempt" && validId(data.id) && typeof data.attemptId === "string" && data.attemptId) {
        const known = questions.get(data.id) && !attempts.has(data.attemptId);
        attempts.set(data.attemptId, known ? { id: data.id, digest: data.answerDigest } : null);
      }
      return;
    }
    if (entry.customType !== "ask-user-delivery-v2" || typeof entry.details !== "string") return;
    const attempt = attempts.get(entry.details);
    if (!attempt) return;
    const question = questions.get(attempt.id);
    questions.set(attempt.id, null);
    if (!question || entry.display !== true || typeof entry.content !== "string" || typeof attempt.digest !== "string") return;
    const content = entry.content;
    const prefix = `Answer to question #${attempt.id} “${question}”: `;
    if (!content.startsWith(prefix) || createHash("sha256").update(content).digest("hex") !== attempt.digest) return;
    const answer = content.slice(prefix.length);
    if (answer.trim()) return { id: attempt.id, question, answer };
  };
}

export type SessionHistory = {
  userMessages: Inspection["userMessages"];
  calls: ToolCallData[];
  peers: ToolCallData[];
};

function textOf(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) return content.filter((c: any) => c?.type === "text").map((c: any) => c.text).join("\n");
  return "";
}

export function collectHistory(branch: readonly SessionEntry[], callId: string, limits: Config["context"]): SessionHistory {
  const users: ({ content: unknown } | AskAnswer)[] = [];
  let latestUserMessage: { content: unknown } | undefined;
  const readAnswer = readAskAnswers();
  const calls: ToolCallData[] = [];
  const pushBounded = <T>(items: T[], value: T, limit: number): void => {
    if (!limit) return;
    items.push(value);
    if (items.length > limit) items.shift();
  };
  const currentMessage = branch.findLastIndex(entry => entry.type === "message" && entry.message.role === "assistant" &&
    Array.isArray(entry.message.content) && entry.message.content.some(part => part.type === "toolCall" && part.id === callId));
  const peers: ToolCallData[] = [];

  for (const [index, entry] of branch.entries()) {
    if (entry.type === "custom" || entry.type === "custom_message") {
      const answer = readAnswer(entry);
      if (answer) pushBounded(users, answer, limits.userMessages);
      continue;
    }
    if (entry.type !== "message") continue;
    const message = entry.message;
    if (message.role === "user" && limits.userMessages) {
      latestUserMessage = { content: message.content };
      pushBounded(users, latestUserMessage, limits.userMessages);
    }
    if (message.role !== "assistant" || !Array.isArray(message.content)) continue;
    if (currentMessage >= 0 && index > currentMessage) continue;
    let reachedCurrent = false;
    for (const part of message.content) {
      if (part.type !== "toolCall") continue;
      if (index === currentMessage && part.id === callId) { reachedCurrent = true; continue; }
      const previous = fromPiHistory(part);
      if (index === currentMessage) peers.push(previous);
      if (!reachedCurrent) pushBounded(calls, previous, limits.toolCalls);
    }
  }
  // A run of answers to individual questions can fill the recent-message window.
  if (latestUserMessage && !users.includes(latestUserMessage)) users.unshift(latestUserMessage);
  return { userMessages: users.map(user => "content" in user ? textOf(user.content) : user), calls, peers };
}
