import type { CustomEntry, ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

const STATE_ENTRY = "guard-state";

export function createSessionState(pi: Pick<ExtensionAPI, "appendEntry">) {
  let generation = 0;
  let enabled = true;
  const touched = new Set<string>();

  function invalidate(): void {
    generation++;
  }

  return {
    get generation() { return generation; },
    get enabled() { return enabled; },
    get touched(): ReadonlySet<string> { return touched; },
    invalidate,
    restore(sessionManager: Pick<ExtensionContext["sessionManager"], "getBranch">) {
      invalidate();
      enabled = true;
      const entry = sessionManager.getBranch().findLast(
        (entry): entry is CustomEntry => entry.type === "custom" && entry.customType === STATE_ENTRY,
      );
      enabled = (entry?.data as { enabled?: boolean } | undefined)?.enabled !== false;
    },
    setEnabled(value: boolean) {
      pi.appendEntry(STATE_ENTRY, { enabled: value });
      enabled = value;
      invalidate();
    },
    clearTouched() {
      touched.clear();
    },
    recordWrites(paths: readonly string[]) {
      for (const path of paths) touched.add(path);
    },
  };
}
