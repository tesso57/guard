import assert from "node:assert/strict";
import test from "node:test";
import { callDecisions } from "./index.ts";

test("Decisions retries temporary failures with one shared timeout and stops after two attempts", async (t) => {
  const previousKey = process.env.GUARD_OPENAI_API_KEY;
  process.env.GUARD_OPENAI_API_KEY = "test-key";
  t.after(() => {
    if (previousKey === undefined) delete process.env.GUARD_OPENAI_API_KEY;
    else process.env.GUARD_OPENAI_API_KEY = previousKey;
  });
  const config = { baseUrl: "https://decisions-fixture.invalid/v1", timeoutMs: 6_000 };
  let statuses = [429, 200];
  const requests: (AbortSignal | null | undefined)[] = [];
  const fetch = t.mock.method(globalThis, "fetch", async (_url: string, options: RequestInit) => {
    requests.push(options.signal);
    const status = statuses.shift();
    return Response.json({ answers: [] }, { status });
  });

  assert.deepEqual(await callDecisions(config, {}), []);
  assert.equal(fetch.mock.callCount(), 2);
  assert.ok(requests[0]);
  assert.equal(requests[0], requests[1]);

  statuses = [503, 503, 200];
  await assert.rejects(callDecisions(config, {}), /Decisions API 503/);
  assert.equal(fetch.mock.callCount(), 4);
  assert.deepEqual(statuses, [200]);

  statuses = [401, 200];
  await assert.rejects(callDecisions(config, {}), /Decisions API 401 \(authentication failed\)/);
  assert.equal(fetch.mock.callCount(), 5);
  assert.deepEqual(statuses, [200]);

  const controller = new AbortController();
  controller.abort(new Error("cancelled before judgement"));
  await assert.rejects(callDecisions(config, {}, controller.signal), /cancelled before judgement/);
  assert.equal(fetch.mock.callCount(), 5);
});

test("Decisions cancels and releases an oversized response before retrying", async (t) => {
  const previousKey = process.env.GUARD_OPENAI_API_KEY;
  process.env.GUARD_OPENAI_API_KEY = "test-key";
  t.after(() => {
    if (previousKey === undefined) delete process.env.GUARD_OPENAI_API_KEY;
    else process.env.GUARD_OPENAI_API_KEY = previousKey;
  });

  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    start(controller) { controller.enqueue(new Uint8Array(1_048_577)); },
    cancel() { cancelled = true; },
  });
  const responses = [new Response(body), Response.json({ answers: [] })];
  const fetch = t.mock.method(globalThis, "fetch", async () => {
    if (responses.length === 1) {
      assert.equal(cancelled, true);
      assert.equal(body.locked, false);
    }
    const response = responses.shift();
    assert.ok(response);
    return response;
  });

  assert.deepEqual(await callDecisions({ baseUrl: "https://decisions-fixture.invalid/v1", timeoutMs: 6_000 }, {}), []);
  assert.equal(fetch.mock.callCount(), 2);
});
