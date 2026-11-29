import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { createMockPi } from "../../lib/pi/mock-pi.fixture.ts";
import { loadConfig } from "../../lib/config/index.ts";
import { ToolCall } from "../domain/inspection.ts";
import { buildRequest } from "../model/judge.ts";
import { inspectCall } from "./inspection.ts";

const question = "Which format should I use?";
const answer = "Please use Markdown";
const content = `Answer to question #1 “${question}”: ${answer}`;
const state = (data: unknown) => ({ type: "custom" as const, customType: "ask-user-state-v1", data });
const asked = state({ kind: "question", question: { id: 1, question, options: ["CSV", "Markdown"] } });
const attempt = { kind: "attempt", id: 1, attemptId: "a1" };
const answerDigest = createHash("sha256").update(content).digest("hex");
const selected = state({ ...attempt, answerDigest });
const received = { type: "custom_message" as const, customType: "ask-user-delivery-v2", details: "a1", display: true, content };

function inspectHistory(...entries: (typeof asked | typeof received)[]): ToolCall {
  const mock = createMockPi();
  Object.assign(mock.sessionManager, { getBranch: () => entries });
  const call = { id: "t1", name: "read", input: { path: "example.md" } };
  const [config] = loadConfig();
  config.context.userMessages = 3;
  return inspectCall(mock.context, call, config, new Set());
}

function replay(...entries: (typeof asked | typeof received)[]) {
  return inspectHistory(...entries).context.userMessages.filter(message => typeof message !== "string");
}

test("a tool call keeps its original input and groups the context used for judgement", () => {
  const mock = createMockPi();
  Object.assign(mock.sessionManager, { getBranch: () => [asked, selected, received] });
  const call = { id: "t1", name: "write", input: { path: ".env", content: "private fixture" } };
  const [cfg] = loadConfig();
  cfg.context.userMessages = 3;
  const toolCall = inspectCall(mock.context, call, cfg, new Set());
  const { context } = toolCall;

  assert.deepEqual(ToolCall.parse(toolCall), toolCall);
  assert.deepEqual(toolCall.input, call.input);
  assert.equal(context.inputWithheld, true);
  assert.ok(!JSON.stringify(context.input).includes(call.input.content));
  assert.equal(ToolCall.safeParse({ ...toolCall, context: { ...context, attachments: { files: { "example.md": 1 } } } }).success, false);
  assert.equal(ToolCall.safeParse({ ...toolCall, context: { ...context, writes: [1] } }).success, false);
  assert.equal(buildRequest(cfg, toolCall).truncated, false);
  for (const field of ["history", "attachments"] as const) {
    const incomplete = { ...context, [field]: { ...context[field], incomplete: true } };
    assert.equal(buildRequest(cfg, { ...toolCall, context: incomplete }).truncated, true);
  }
});

test("the first matched delivery contributes the human's answer and keeps the assistant's question out of user instructions", () => {
  const call = inspectHistory(asked, selected, received, received);
  const answers = call.context.userMessages;
  assert.deepEqual(answers, [{ id: 1, question, answer }]);
  const [cfg] = loadConfig();
  const { body } = buildRequest(cfg, {
    ...call,
    context: { ...call.context, userMessages: ["Please write a report", ...answers] },
  });
  const items = body.input as { role?: string; type?: string; content?: { text: string }[]; output?: string }[];
  const user = items.filter(item => item.role === "user").at(-1)!.content![0].text;
  assert.ok(user.includes(answer));
  assert.ok(!user.includes(question));
  const context = JSON.parse(items.find(item => item.type === "function_call_output")!.output!);
  assert.deepEqual(context.questionsAskedByAssistant, [{ id: 1, question }]);
});

test("pending, unmatched and altered deliveries do not become user intent", () => {
  assert.deepEqual(replay(asked, selected), []);
  assert.deepEqual(replay(asked, received, selected), []);
  assert.deepEqual(replay(selected, asked, received), []);
  assert.deepEqual(replay(asked, selected, { ...received, details: "sibling" }), []);
  assert.deepEqual(replay(asked, selected, { ...received, customType: "unrelated" }), []);
  assert.deepEqual(replay(asked, selected, { ...received, display: false }), []);
  assert.deepEqual(replay(asked, selected, { ...received, content: content + " changed" }), []);
  assert.deepEqual(replay(asked, state(attempt), received), []);
  assert.deepEqual(replay(asked, state({ ...attempt, id: 2, answerDigest }), received), []);
  assert.deepEqual(replay(asked, selected, selected, received), []);
});

test("an earlier delivered dismissal or unverified response closes all attempts for the question", () => {
  const earlierAttempt = state({ ...attempt, attemptId: "older" });
  const earlierDelivery = { ...received, details: "older", content: "dismissed" };
  assert.deepEqual(replay(asked, selected, earlierAttempt, earlierDelivery, received), []);
  assert.deepEqual(replay(asked, selected, asked, received), []);
});
