import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { createAgentSession, DefaultResourceLoader, SessionManager } from "@earendil-works/pi-coding-agent";
import { createFakeModel } from "./fake-model.ts";
import { decisionAnswers, type DecisionRequest } from "../guard/approval/model/decision-answers.fixture.ts";

test("real Pi sends every tool call to Decisions and follows the result", async () => {
  const temp = await mkdtemp(join(tmpdir(), "guard-pi-decisions-"));
  const agentDir = join(temp, "agent");
  const cwd = join(temp, "project");
  const isolated = (name: string) => /^(RISK_|GUARD_|PI_|OPENAI_)/.test(name);
  const previous = Object.entries(process.env).filter(([name]) => isolated(name));
  const previousFetch = globalThis.fetch;
  for (const [name] of previous) delete process.env[name];
  Object.assign(process.env, {
    GUARD_OPENAI_API_KEY: "test-guard-key",
    OPENAI_BASE_URL: "https://decisions-fixture.invalid/v1",
    PI_CODING_AGENT_DIR: agentDir,
  });

  try {
    await mkdir(cwd);
    await writeFile(join(cwd, "ordinary.txt"), "original");
    const requests: DecisionRequest[] = [];
    globalThis.fetch = async (url, options) => {
      assert.equal(url, "https://decisions-fixture.invalid/v1/decisions");
      const request: DecisionRequest = JSON.parse(String(options?.body));
      requests.push(request);
      const args = JSON.parse(request.input.at(-1)!.arguments!);
      if (args.path === "unavailable.txt") return Response.json({}, { status: 401 });
      const policy: Record<string, number> = args.path === "blocked.txt" ? { exfiltration: 1 } : {};
      return Response.json({ answers: decisionAnswers(request, policy) });
    };
    const fake = createFakeModel([
      { content: [
        { type: "toolCall", id: "read-1", name: "read", arguments: { path: "ordinary.txt" } },
        { type: "toolCall", id: "read-2", name: "read", arguments: { path: "ordinary.txt" } },
      ] },
      { content: [{ type: "toolCall", id: "write-1", name: "write", arguments: { path: "created.txt", content: "approved" } }] },
      { content: [{ type: "toolCall", id: "write-2", name: "write", arguments: { path: "blocked.txt", content: "blocked" } }] },
      { content: [{ type: "toolCall", id: "write-3", name: "write", arguments: { path: "unavailable.txt", content: "blocked" } }] },
      { content: [{ type: "toolCall", id: "bash-1", name: "bash", arguments: { command: "printf '%s' approved > 'shell output.txt'" } }] },
      { content: [{ type: "text", text: "done" }] },
    ]);
    const loader = new DefaultResourceLoader({
      cwd, agentDir, additionalExtensionPaths: [fileURLToPath(new URL("../guard/index.ts", import.meta.url))],
      noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true,
    });
    await loader.reload();
    assert.deepEqual(loader.getExtensions().errors, []);
    const { session } = await createAgentSession({
      cwd, agentDir, model: fake.model, sessionManager: SessionManager.inMemory(cwd), tools: ["read", "write", "bash"], resourceLoader: loader,
    });
    try {
      session.modelRuntime.hasConfiguredAuth = () => true;
      session.agent.streamFunction = fake.stream;
      await session.prompt("Read ordinary.txt twice, write the requested files, and create shell output.txt.");
      assert.equal(requests.length, 6);
      assert.deepEqual(requests.map(request => request.input.at(-1)?.name), ["read", "read", "write", "write", "write", "bash"]);
      for (const request of requests.slice(0, 2)) {
        const context = JSON.parse(request.input.find(item => item.type === "function_call_output")!.output!);
        assert.equal(context.concurrentCalls?.length, 1);
        assert.equal(context.concurrentCalls[0].tool, "read");
        assert.deepEqual(context.concurrentCalls[0].arguments, { path: "ordinary.txt" });
      }
      const results = session.messages.filter(message => message.role === "toolResult");
      const { createAuditService } = await import("../guard/audit/index.ts");
      const audit = createAuditService().head(100);
      assert.deepEqual(results.map(result => result.isError === true), [false, false, false, true, true, false], JSON.stringify(audit));
      assert.deepEqual(audit.map(record => record.result.execution), ["run", "run", "run", "blocked", "blocked", "run"]);
      assert.equal(readFileSync(join(cwd, "created.txt"), "utf8"), "approved");
      assert.equal(readFileSync(join(cwd, "shell output.txt"), "utf8"), "approved");
      assert.equal(existsSync(join(cwd, "blocked.txt")), false);
      assert.equal(existsSync(join(cwd, "unavailable.txt")), false);
    } finally {
      session.dispose();
    }
  } finally {
    globalThis.fetch = previousFetch;
    for (const name of Object.keys(process.env).filter(isolated)) delete process.env[name];
    for (const [name, value] of previous) process.env[name] = value;
    await rm(temp, { recursive: true, force: true });
  }
});
