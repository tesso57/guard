import { retry } from "./retry.ts";

export type ScoreAnswer = { type: "score"; name: string; score: number; confidence: number; probabilities: { value: number; label?: string; probability: number }[] };
type PredicateAnswer = { type: "predicate"; name: string; probability: number };
type ChoiceAnswer = { type: "choice"; name: string; choice: string; confidence: number };
export type Answer = ScoreAnswer | PredicateAnswer | ChoiceAnswer | { type: "refusal"; name: string };

export class DecisionResponseError extends Error {}

export function validBaseUrl(value: unknown): value is string {
  if (typeof value !== "string" || !value.trim() || /[?#]/.test(value)) return false;
  try {
    const url = new URL(value);
    return (url.protocol === "http:" || url.protocol === "https:") && !url.username && !url.password && !url.search && !url.hash;
  } catch { return false; }
}

const MAX_RESPONSE_BYTES = 1_048_576;

function cancelResponseBody(response: Response): void {
  try { void response.body?.cancel().catch(() => {}); } catch { /* Cleanup is best effort. */ }
}

async function waitWithSignal<T>(pending: Promise<T>, signal: AbortSignal): Promise<T> {
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(signal.reason ?? new Error("aborted"));
    signal.addEventListener("abort", onAbort, { once: true });
    if (signal.aborted) onAbort();
  });
  try { return await Promise.race([pending, aborted]); }
  finally { if (onAbort) signal.removeEventListener("abort", onAbort); }
}

async function readLimitedChunks(
  reader: ReadableStreamDefaultReader<Uint8Array>, signal: AbortSignal,
): Promise<Uint8Array[]> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { value, done } = await waitWithSignal(reader.read(), signal);
    if (done) return chunks;
    if (chunks.length >= 4096) throw new DecisionResponseError("Decisions API: response too fragmented");
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) throw new DecisionResponseError("Decisions API: response too large");
    chunks.push(value);
  }
}

async function readResponseChunks(res: Response, signal: AbortSignal): Promise<Uint8Array[]> {
  if (!res.body) throw new DecisionResponseError("Decisions API: invalid JSON response");
  const reader = res.body.getReader();
  try {
    return await readLimitedChunks(reader, signal);
  } catch (cause) {
    try { void reader.cancel().catch(() => {}); } catch {   }
    throw cause;
  } finally {
    try { reader.releaseLock(); } catch {   }
  }
}

async function readDecisionResponse(res: Response, signal: AbortSignal): Promise<{ answers?: Answer[] }> {
  const chunks = await readResponseChunks(res, signal);
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks)));
  } catch {
    throw new DecisionResponseError("Decisions API: invalid JSON response");
  }
}

function sendDecisionRequest(
  cfg: { baseUrl: string }, key: string, body: unknown, signal: AbortSignal,
): Promise<Response> {
  const serializedBody = JSON.stringify(body);
  if (signal.aborted) throw signal.reason ?? new Error("aborted");
  const pending = fetch(`${cfg.baseUrl}/decisions`, {
    method: "POST",
    redirect: "manual",
    signal,
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: serializedBody,
  });
  void pending.then((late) => {
    if (signal.aborted) cancelResponseBody(late);
  }, () => {});
  return pending;
}

export async function callDecisions(cfg: { baseUrl: string; timeoutMs: number }, body: unknown, signal?: AbortSignal): Promise<Answer[]> {
  if (signal?.aborted) throw signal.reason ?? new Error("aborted");
  if (!validBaseUrl(cfg.baseUrl)) throw new Error("Decisions API: invalid base URL");
  const key = process.env.GUARD_OPENAI_API_KEY;
  if (!key) throw new Error("GUARD_OPENAI_API_KEY is not set");
  const timeout = AbortSignal.timeout(cfg.timeoutMs);
  const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
  return retry<Answer[]>(async () => {
    if (signal?.aborted) throw signal.reason ?? new Error("aborted");
    if (timeout.aborted) throw new Error("Decisions API: request timeout");
    try {
      const res = await waitWithSignal(sendDecisionRequest(cfg, key, body, requestSignal), requestSignal);
      if (res.ok) {
        const data = await readDecisionResponse(res, requestSignal);
        if (!Array.isArray(data?.answers)) throw new DecisionResponseError("Decisions API: response has no answers");
        return { ok: true, value: data.answers };
      }
      cancelResponseBody(res);
      const hints: Record<number, string> = { 400: "invalid request", 401: "authentication failed", 403: "access denied", 404: "endpoint not found", 429: "rate limited" };
      const error = new Error(`Decisions API ${res.status}${hints[res.status] ? ` (${hints[res.status]})` : ""}`);
      return { ok: false, error, retryable: res.status === 429 || res.status >= 500 };
    } catch (cause) {
      if (signal?.aborted) throw cause;
      const error = timeout.aborted ? new Error("Decisions API: request timeout")
        : cause instanceof DecisionResponseError ? cause : new Error("Decisions API: request failed");
      return { ok: false, error, retryable: !timeout.aborted };
    }
  }, { attempts: 2 });
}
