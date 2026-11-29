type Attempt<T> =
  | { ok: true; value: T }
  | { ok: false; error: Error; retryable: boolean };

export async function retry<T>(run: () => Promise<Attempt<T>>, { attempts }: { attempts: number }): Promise<T> {
  let result = await run();
  for (let used = 1; used < attempts && !result.ok && result.retryable; used++) {
    result = await run();
  }

  if (!result.ok) throw result.error;
  return result.value;
}
