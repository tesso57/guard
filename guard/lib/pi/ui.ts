import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import { escapeTerminalText } from "../text/terminal.ts";

const ALLOW = "Allow (this time only)";
const DENY = "Deny";

export async function askForApproval(ctx: ExtensionContext, text: string, timeoutMs: number): Promise<"approved" | "denied"> {
  const choice = await ctx.ui.select(escapeTerminalText(text), [ALLOW, DENY], { timeout: timeoutMs, signal: ctx.signal });
  return choice === ALLOW ? "approved" : "denied";
}

export function warning(ctx: ExtensionContext, text: string | undefined): void {
  if (!text) return;

  try {
    if (ctx.hasUI) ctx.ui.notify(escapeTerminalText(text), "warning");
    else process.stderr.write(escapeTerminalText(text) + "\n");
  } catch { /* A notification failure does not change a decision. */ }
}
