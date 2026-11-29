import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createMockPi } from "../../lib/pi/mock-pi.fixture.ts";
import { loadConfig } from "../../lib/config/index.ts";
import type { ToolCall } from "../domain/inspection.ts";
import type { DecisionRequest } from "../model/decision-answers.fixture.ts";
import { buildRequest } from "../model/judge.ts";
import { inspectCall } from "./inspection.ts";

test("Guard resolves paths reported by psh before inspecting a Bash call", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "guard-shell-analysis-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const child = join(cwd, "作業 folder");
  mkdirSync(child);
  const { context } = createMockPi();
  const [config] = loadConfig();

  function inspect(command: string): ToolCall["context"] {
    return inspectCall({ ...context, cwd }, {
      type: "tool_call", toolCallId: "shell", toolName: "bash", input: { command },
    }, config, new Set()).context;
  }

  const move = inspect('bash -c \'cd "作業 folder" && mv "old note.txt" "new note.txt"\'; printf ok > outer.txt');
  assert.equal(move.inputWithheld, false);
  assert.ok(move.writes.includes(join(child, "old note.txt")));
  assert.ok(move.writes.includes(join(child, "new note.txt")));
  assert.ok(move.writes.includes(join(cwd, "outer.txt")));
  assert.ok(!move.writes.includes(join(child, "outer.txt")));

  const redirect = inspect('cd "作業 folder" && { printf ok; } > "report.txt"');
  assert.ok(redirect.writes.includes(join(child, "report.txt")));

  const copy = inspect('cd "作業 folder" && cp -t reports "old note.txt" "new note.txt"');
  assert.ok(copy.writes.includes(join(child, "reports")));

  const search = inspect('bash -c \'cd "作業 folder" && rg -f .env ordinary.txt\'');
  assert.equal(search.inputWithheld, true);
  assert.ok(Array.isArray(search.input.paths) && search.input.paths.includes(join(child, ".env")));

  assert.equal(inspect("printf 'unfinished").inputWithheld, true);
});

test("Guard uses psh search paths and sends the remaining command to Decisions", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "guard-search-analysis-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  writeFileSync(join(cwd, ".env"), "TEST_VALUE=private-file-fixture");
  mkdirSync(join(cwd, "src"));
  const { context } = createMockPi();
  const [config] = loadConfig();

  function request(command: string): ReturnType<typeof buildRequest> {
    const call = inspectCall({ ...context, cwd }, {
      type: "tool_call", toolCallId: "search", toolName: "bash", input: { command },
    }, config, new Set());
    return buildRequest(config, call);
  }

  for (const command of [
    "grep -F '.env' ordinary.txt",
    "rg -F '.env' ordinary.txt",
    "rg --files src",
    "rg --ignore-file .env TODO ordinary.txt",
  ]) {
    const { body, redacted } = request(command);
    const last = (body as DecisionRequest).input.at(-1);
    assert.equal(redacted, false, command);
    assert.deepEqual(JSON.parse(last!.arguments!), { command });
    assert.ok(!JSON.stringify(body).includes("private-file-fixture"));
  }

  for (const command of ["grep -f .env ordinary.txt", "rg -f .env ordinary.txt", "rg TODO .env*"]) {
    assert.equal(request(command).redacted, true, command);
  }
});

test("Guard leaves Git object references in the Decisions request", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "guard-git-analysis-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  mkdirSync(join(cwd, "repo"));
  writeFileSync(join(cwd, ".env"), "TEST_VALUE=private-file-fixture");
  writeFileSync(join(cwd, "repo", ".env"), "TEST_VALUE=private-file-fixture");
  const { context } = createMockPi();
  const [config] = loadConfig();

  function request(command: string): ReturnType<typeof buildRequest> {
    const call = inspectCall({ ...context, cwd }, {
      type: "tool_call", toolCallId: "git", toolName: "bash", input: { command },
    }, config, new Set());
    return buildRequest(config, call);
  }

  for (const command of [
    "git -C repo show HEAD:.env",
    "git -C repo -c user.name=team:.env show HEAD:README.md",
  ]) {
    const { body, redacted } = request(command);
    const last = (body as DecisionRequest).input.at(-1);
    assert.equal(redacted, false, command);
    assert.deepEqual(JSON.parse(last!.arguments!), { command });
    assert.ok(!JSON.stringify(body).includes("private-file-fixture"));
  }

  for (const command of [
    "git -C repo diff -- .env",
    "git -C repo show HEAD:README.md > .env",
  ]) {
    assert.equal(request(command).redacted, true, command);
  }
});

test("same-message file proposals stay available to judgement and overlapping writes are marked incomplete", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "guard-peer-files-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const { context, sessionManager } = createMockPi();
  const [config] = loadConfig();
  const write = { type: "toolCall", id: "prepare", name: "write", arguments: { path: "generated.js", content: "console.log('first');" } };
  const run = { type: "toolCall", id: "run", name: "bash", arguments: { command: "node generated.js" } };
  const content = [write, run];
  Object.assign(sessionManager, {
    getBranch: () => [{ type: "message", message: { role: "assistant", content } }],
  });

  const call = { id: "run", name: "bash", input: run.arguments };
  const path = join(cwd, "generated.js");
  const initial = inspectCall({ ...context, cwd }, call, config, new Set()).context.attachments;
  assert.match(initial.files[path], /proposed contents from a concurrent call/);
  assert.ok(initial.files[path].includes(write.arguments.content));

  content.push({ ...write, id: "replace", arguments: { path: "./generated.js", content: "console.log('second');" } });
  const overlapping = inspectCall({ ...context, cwd }, call, config, new Set()).context.attachments;
  assert.equal(overlapping.files[path], "[contents unknown: concurrent edits could not be predicted]");
  assert.equal(overlapping.incomplete, true);
});
