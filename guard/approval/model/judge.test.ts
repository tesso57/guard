import assert from "node:assert/strict";
import test from "node:test";
import type { Config } from "../../lib/config/index.ts";
import type { ToolCall } from "../domain/inspection.ts";
import { buildRequest } from "./judge.ts";

test("every outbound context slot receives final bearer redaction", () => {
  const secrets = {
    user: "opaque-user-cookie",
    history: "opaque-history-signature",
    attachment: "opaque-attachment-token",
    peer: "opaque-peer-cookie",
    current: "opaque-current-signature",
    setting: "opaque-setting-cookie",
  };
  const call: ToolCall = {
    id: "current",
    name: "fetch",
    input: { url: `https://example.test/current?sig=${secrets.current}&format=json` },
    context: {
      input: { url: `https://example.test/current?sig=${secrets.current}&format=json` },
      sessionId: "session",
      cwd: "/workspace/project",
      userMessages: [`Cookie: session=${secrets.user}`],
      history: { calls: [{ id: "prior", name: "fetch", input: { url: `https://example.test/prior?signature=${secrets.history}` } }] },
      attachments: { files: { "notes.txt": `https://example.test/file?token=${secrets.attachment}` } },
      peers: [{ id: "peer", name: "request", input: { headers: ["Cookie", `session=${secrets.peer}`] } }],
      executionSettings: [`Cookie: session=${secrets.setting}`],
      fingerprint: "fixture",
      writes: [],
    },
  };
  const cfg = {
    api: { model: "fixture-model", baseUrl: "https://example.test/v1", timeoutMs: 6_000 },
    context: { maxFieldChars: 12_000, userMessages: 3, toolCalls: 8 },
  } satisfies Pick<Config, "api" | "context">;

  const { body, redacted } = buildRequest(cfg, call);
  const serialized = JSON.stringify(body);
  for (const secret of Object.values(secrets)) assert.ok(!serialized.includes(secret), secret);
  assert.ok(serialized.includes("format=json"));
  assert.equal(redacted, true);
});
