import assert from "node:assert/strict";
import test from "node:test";
import { parseRiskScore } from "./judge.ts";

test("risk scores accept fractional values and reject values outside the finite range", () => {
  for (const score of [0, 2.25, 4]) assert.equal(parseRiskScore(score), score);
  for (const score of [-1, 4.01, Infinity, NaN, "2.25", undefined]) assert.equal(parseRiskScore(score), undefined);
});
