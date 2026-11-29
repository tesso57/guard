import assert from "node:assert/strict";
import test from "node:test";
import { parseConfig } from "./index.ts";

test("environment overrides are validated independently", () => {
  const [config, warnings] = parseConfig({
    disabled: false,
    api: { model: "nested", timeoutMs: 9000 },
    context: { userMessages: 6, toolCalls: 101 },
    thresholds: { confirmScore: 3, confirmPHigh: 0.7, blockPHigh: 0.6 },
  }, {
    RISK_DISABLE: "1",
    OPENAI_BASE_URL: " https://fixture.invalid/v1/// ",
    RISK_MODEL: "   ",
    RISK_TIMEOUT_MS: "120000.5",
    RISK_CONFIRM_AT: "1.25",
  });

  assert.equal(config.disabled, true);
  assert.deepEqual(config.api, { model: "nested", baseUrl: "https://fixture.invalid/v1", timeoutMs: 9000 });
  assert.deepEqual(config.context, { userMessages: 6, toolCalls: 8, maxFieldChars: 12_000 });
  assert.equal(config.thresholds.confirmScore, 1.25);
  for (const field of ["context.toolCalls", "RISK_MODEL", "RISK_TIMEOUT_MS", "thresholds.confirmPHigh"]) {
    assert.ok(warnings.some(warning => warning.startsWith(field)), field);
  }
});

test("an invalid endpoint is unusable and invalid settings use defaults", () => {
  const [config, warnings] = parseConfig({
    api: { baseUrl: "https://example.invalid/v1?query=1" },
    confirmation: null,
    thresholds: { blockExfil: null },
  }, {});

  assert.equal(config.api.baseUrl, "");
  assert.equal(config.confirmation.timeoutMs, 600_000);
  assert.equal(config.thresholds.blockExfil, 0.8);
  for (const warning of [
    "api.baseUrl is invalid",
    "confirmation must contain an object",
    "thresholds.blockExfil is invalid",
  ]) {
    assert.ok(warnings.some(value => value.startsWith(warning)), warning);
  }
});
