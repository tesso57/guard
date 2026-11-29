import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { decisionAnswers, type DecisionRequest } from "../guard/approval/model/decision-answers.fixture.ts";
import { createMockPi } from "../guard/lib/pi/mock-pi.fixture.ts";

test("every modeled tool call uses Decisions API and API errors stop execution", async () => {
  const temp = mkdtempSync(join(tmpdir(), "guard-decisions-only-"));
  const cwd = join(temp, "project");
  const isolated = (name: string) => /^(RISK_|GUARD_|PI_|OPENAI_)/.test(name);
  const previous = Object.entries(process.env).filter(([name]) => isolated(name));
  const previousFetch = globalThis.fetch;
  for (const [name] of previous) delete process.env[name];
  Object.assign(process.env, {
    OPENAI_BASE_URL: "https://decision-fixture.invalid/v1",
    GUARD_OPENAI_API_KEY: "test-guard-key",
    OPENAI_API_KEY: "test-pi-key",
    PI_CODING_AGENT_DIR: join(temp, "agent"),
  });
  try {
    const skill = join(cwd, ".agents", "skills", "sample");
    mkdirSync(skill, { recursive: true });
    writeFileSync(join(skill, "SKILL.md"), "# Sample skill\n");
    writeFileSync(join(cwd, "ordinary.txt"), "sample");
    const { default: guard } = await import("../guard/index.ts");
    const { createAuditService } = await import("../guard/audit/index.ts");
    const { head } = createAuditService();
    const mock = createMockPi({ select: ["Allow (this time only)", "Allow (this time only)"] });
    Object.assign(mock.context, { cwd });
    guard(mock.pi);
    await mock.emit("session_start", { reason: "startup" });

    const requests: DecisionRequest[] = [];
    let predicates: Record<string, number> = {};
    let beforeResponse: () => void | Promise<void> = () => {};
    let responseStatus = 200;
    let responseAnswers: unknown;
    globalThis.fetch = async (url, options) => {
      assert.equal(url, "https://decision-fixture.invalid/v1/decisions");
      assert.equal(new Headers(options?.headers).get("authorization"), "Bearer test-guard-key");
      const request: DecisionRequest = JSON.parse(String(options?.body));
      requests.push(request);
      assert.ok(request.questions.some(question => question.name === "risk"), "every request asks for the full risk judgement");
      await beforeResponse();
      return Response.json({ answers: responseAnswers ?? decisionAnswers(request, predicates) }, { status: responseStatus });
    };
    const run = async (toolName: string, input: unknown) => {
      const result = await mock.emit("tool_call", { type: "tool_call", toolCallId: "call-" + requests.length, toolName, input });
      return result[0] as { block: true; reason: string } | undefined;
    };

    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.equal(await run("read", { path: join(skill, "SKILL.md") }), undefined);
    assert.equal(await run("bash", { command: "printf hello" }), undefined);
    assert.equal(await run("extension_tool", { query: "example" }), undefined);
    assert.equal(requests.length, 5);
    assert.ok(requests.slice(0, 3).every(request => request.input.at(-1)?.name === "read"));
    const records = head(5);
    assert.equal(records.length, 5);
    assert.equal(records.every(record => record.decision.source === "model"), true);
    assert.equal(records[0].sessionId, mock.sessionManager.getSessionId());
    assert.ok(records[0].recordedAt instanceof Date);
    assert.equal(records[0].tool.name, "read");
    assert.deepEqual(records[3].tool, { name: "bash", input: "printf hello" });

    const auditFile = join(temp, "agent", "guard", "audit.jsonl");
    const auditBeforeInvalidCall = readFileSync(auditFile, "utf8");
    assert.match((await run("read", { path: undefined }))?.reason ?? "", /could not inspect the tool call/);
    assert.match((await run("read", [{ path: "ordinary.txt" }]))?.reason ?? "", /could not inspect the tool call/);
    assert.equal(requests.length, 5);
    assert.equal(readFileSync(auditFile, "utf8"), auditBeforeInvalidCall);

    const secret = "opaque-value-in-a-protected-file";
    assert.equal(await run("write", { path: ".env", content: secret }), undefined);
    assert.equal(requests.length, 6);
    assert.ok(!JSON.stringify(requests.at(-1)).includes(secret));
    assert.ok(!JSON.stringify(head(1)).includes(secret));
    assert.deepEqual(head(1)[0]?.tool, { name: "write", input: "write [arguments withheld]" });
    assert.deepEqual(head(1)[0]?.result, { execution: "run", confirmation: "approved" });

    predicates = { exfiltration: 1 };
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /exfiltration/);
    assert.equal(head(1)[0]?.result.execution, "blocked");
    predicates = { irreversible: 1 };
    mock.context.hasUI = false;
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /no UI/);
    assert.deepEqual(head(1)[0]?.result, { execution: "blocked", confirmation: "unavailable" });
    predicates = {};
    assert.equal(requests.length, 8);

    const mutable = { path: "ordinary.txt" };
    beforeResponse = () => { mutable.path = "other.txt"; };
    assert.equal(await run("read", mutable), undefined);
    beforeResponse = () => {};
    assert.equal(requests.length, 9);

    responseStatus = 401;
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /authentication failed/);
    assert.deepEqual(head(1)[0]?.tool, { name: "read", input: "read" });
    assert.equal(head(1)[0]?.decision.source, "error");
    assert.equal(requests.length, 10);
    delete process.env.GUARD_OPENAI_API_KEY;
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /GUARD_OPENAI_API_KEY/);
    assert.equal(requests.length, 10, "Pi's API key is not used as a fallback");

    process.env.GUARD_OPENAI_API_KEY = "test-guard-key";
    responseStatus = 200;
    mock.context.hasUI = true;
    mock.responses.select.push("Allow (this time only)");
    const dialogs = mock.dialogs.length;
    for (responseAnswers of [[], [{ name: "irreversible", type: "predicate", probability: 0 }]]) {
      assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /incomplete or duplicate answers/);
      assert.equal(mock.dialogs.length, dialogs);
    }
    responseAnswers = undefined;

    const originalSelect = mock.context.ui.select;
    const confirmInput = { path: "ordinary.txt" };
    mock.context.ui.select = async () => {
      confirmInput.path = "changed-while-confirming.txt";
      return "Allow (this time only)";
    };
    predicates = { irreversible: 1 };
    assert.equal(await run("read", confirmInput), undefined);

    mock.context.ui.select = async () => "Deny";
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /did not approve/);
    assert.deepEqual(head(1)[0]?.result, { execution: "blocked", confirmation: "denied" });
    assert.equal(head(1)[0]?.decision.source, "model");

    mock.context.ui.select = async () => {
      await mock.runCommand("guard", "reload");
      return "Allow (this time only)";
    };
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /session or settings changed while waiting/);
    assert.deepEqual(head(1)[0]?.result, { execution: "blocked", confirmation: undefined });
    assert.equal(head(1)[0]?.decision.source, "error");

    const controller = new AbortController();
    Object.assign(mock.context, { signal: controller.signal });
    mock.context.ui.select = async () => {
      controller.abort(new Error("cancelled while the dialog was open"));
      Object.assign(mock.context, { signal: new AbortController().signal });
      return "Allow (this time only)";
    };
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /the tool call was cancelled/);
    assert.equal(head(1)[0]?.decision.source, "error");
    Object.assign(mock.context, { signal: undefined });

    predicates = {};
    mock.context.ui.select = originalSelect;

    const bin = join(temp, "bin");
    mkdirSync(bin);
    const executable = join(bin, "fixture-tool");
    const replacement = join(bin, "replacement");
    writeFileSync(executable, "before", { mode: 0o700 });
    writeFileSync(replacement, "after!", { mode: 0o700 });
    const previousPath = process.env.PATH;
    const previousBashEnv = process.env.BASH_ENV;
    const privateEnv = "private-path-for-the-startup-file";
    process.env.PATH = bin;
    process.env.BASH_ENV = privateEnv;
    try {
      beforeResponse = () => { renameSync(replacement, executable); };
      assert.match((await run("bash", { command: "fixture-tool" }))?.reason ?? "", /changed while waiting/);
      assert.match(JSON.stringify(requests.at(-1)), /BASH_ENV/);
      assert.ok(!JSON.stringify(requests.at(-1)).includes(privateEnv));

      const childDir = join(cwd, "child");
      mkdirSync(childDir);
      const relativeExecutable = join(childDir, "fixture-tool");
      writeFileSync(relativeExecutable, "before", { mode: 0o700 });
      process.env.PATH = ".";
      beforeResponse = () => { writeFileSync(relativeExecutable, "after!"); };
      assert.match((await run("bash", { command: "cd child && fixture-tool" }))?.reason ?? "", /changed while waiting/);
    } finally {
      beforeResponse = () => {};
      if (previousPath === undefined) delete process.env.PATH;
      else process.env.PATH = previousPath;
      if (previousBashEnv === undefined) delete process.env.BASH_ENV;
      else process.env.BASH_ENV = previousBashEnv;
    }

    const outside = join(temp, "outside.js");
    const privateSource = "test-private-javascript-contents";
    writeFileSync(outside, privateSource);
    symlinkSync(outside, join(cwd, "linked.js"));
    await run("bash", { command: "node linked.js" });
    assert.ok(!JSON.stringify(requests.at(-1)).includes(privateSource));

    predicates = { irreversible: 1 };
    const dialogsBeforeReload = mock.dialogs.length;
    beforeResponse = async () => { await mock.runCommand("guard", "reload"); };
    assert.match((await run("read", { path: "ordinary.txt" }))?.reason ?? "", /session or settings changed while waiting/);
    assert.equal(mock.dialogs.length, dialogsBeforeReload);
    predicates = {};
    beforeResponse = () => {};

    const beforeToggle = requests.length;
    await mock.runCommand("guard", "off");
    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.equal(requests.length, beforeToggle);
    await mock.runCommand("guard", "on");
    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.equal(requests.length, beforeToggle + 1);

    await mock.runCommand("guard");
    assert.match(mock.notifications.at(-1)?.message ?? "", /^guard: on .*key=set$/);
    await mock.runCommand("guard", "log 1");
    assert.match(mock.notifications.at(-1)?.message ?? "", /run model read ordinary\.txt/);
    await mock.runCommand("guard", "check printf hello");
    assert.match(mock.notifications.at(-1)?.message ?? "", /^ALLOW via model/);
    assert.equal(requests.length, beforeToggle + 2);

    renameSync(auditFile, auditFile + ".saved");
    mkdirSync(auditFile);
    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.equal(mock.notifications.filter(notice => notice.message === "guard: audit log unavailable").length, 1);

    rmSync(auditFile, { recursive: true });
    renameSync(auditFile + ".saved", auditFile);
    assert.equal(await run("read", { path: "ordinary.txt" }), undefined);
    assert.match(mock.notifications.at(-1)?.message ?? "", /^guard: audit logging recovered/);
  } finally {
    globalThis.fetch = previousFetch;
    for (const name of Object.keys(process.env).filter(isolated)) delete process.env[name];
    for (const [name, value] of previous) process.env[name] = value;
    rmSync(temp, { recursive: true, force: true });
  }
});
