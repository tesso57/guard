import type {
  ExtensionAPI,
  ExtensionCommandContext,
  ExtensionContext,
  SessionStartEvent,
  ToolCallEvent,
  ToolCallEventResult,
} from "@earendil-works/pi-coding-agent";
import { checkToolCall, decideToolCall } from "./approval/index.ts";
import { createAuditService } from "./audit/index.ts";
import { loadConfig } from "./lib/config/index.ts";
import { parseGuardCommand } from "./lib/pi/command.ts";
import { createSessionState } from "./lib/pi/session.ts";
import { askForApproval, warning } from "./lib/pi/ui.ts";
import { escapeTerminalText } from "./lib/text/terminal.ts";

export default function guard(pi: ExtensionAPI): void {
  let [config] = loadConfig();
  const audit = createAuditService();
  const session = createSessionState(pi);

  pi.on("session_start", onSessionStart);
  pi.on("session_tree", (_event, ctx) => session.restore(ctx.sessionManager));
  pi.on("session_compact", session.invalidate);
  pi.on("agent_end", session.invalidate);
  pi.on("tool_call", onToolCall);

  pi.registerCommand("guard", {
    description: "Decisions API tool guard: /guard [on|off|check <cmd>|log [n]|reload]",
    handler: onGuardCommand,
  });

  function reload(ctx: ExtensionContext) {
    let warnings: string[];
    [config, warnings] = loadConfig();
    session.invalidate();
    for (const message of warnings) warning(ctx, "guard: " + message);
  }

  function onSessionStart(_event: SessionStartEvent, ctx: ExtensionContext): void {
    session.clearTouched();
    reload(ctx);
    session.restore(ctx.sessionManager);
    if (!config.disabled && session.enabled && !process.env.GUARD_OPENAI_API_KEY) {
      warning(ctx, "guard: GUARD_OPENAI_API_KEY is not set. Decisions API is required to run tools.");
    }
  }

  function onToolCall(event: ToolCallEvent, ctx: ExtensionContext): Promise<ToolCallEventResult | void> {
    return decideToolCall(ctx, event, config, session, {
      confirm: (text, timeoutMs) => askForApproval(ctx, text, timeoutMs),
      record: (decision) => warning(ctx, audit.record(decision)),
    });
  }

  async function onGuardCommand(args: string, ctx: ExtensionCommandContext): Promise<void> {
    const command = parseGuardCommand(args);

    switch (command.name) {
      case "status": {
        const mode = config.disabled ? "disabled" : session.enabled ? "on" : "off";
        ctx.ui.notify(escapeTerminalText(`guard: ${mode} | model=${config.api.model} | key=${process.env.GUARD_OPENAI_API_KEY ? "set" : "unset"}`), "info");
        return;
      }
      case "on":
      case "off":
        session.setEnabled(command.name === "on");
        ctx.ui.notify("guard: " + (session.enabled && config.disabled ? "disabled by configuration" : command.name + " for this session"), "info");
        return;
      case "reload":
        reload(ctx);
        ctx.ui.notify("guard: reloaded settings", "info");
        return;
      case "log": {
        const log = audit.head(command.limit)
          .map(entry =>
            [entry.recordedAt.toISOString(), entry.result.execution, entry.decision.source, entry.tool.input.split("\n")[0]].join(" "))
          .join("\n");
        ctx.ui.notify(escapeTerminalText(log || "guard: the audit log is empty"), "info");
        return;
      }
      case "check":
        return checkGuardCommand(command.command, ctx);
      case "usage":
        ctx.ui.notify(command.message, "info");
        return;
    }
  }

  async function checkGuardCommand(command: string, ctx: ExtensionCommandContext): Promise<void> {
    try {
      const verdict = await checkToolCall(ctx, {
        id: "guard-check-" + Date.now(),
        name: "bash",
        input: { command },
      }, config, session);
      ctx.ui.notify(escapeTerminalText(verdict.action.toUpperCase() + " via model\n" + verdict.reasons.join("\n")), "info");
    } catch (cause) {
      const reason = ctx.signal?.aborted ? "cancelled" : cause instanceof Error ? cause.message : "judgement failed";
      ctx.ui.notify(escapeTerminalText("guard: " + reason), "info");
    }
  }
}
