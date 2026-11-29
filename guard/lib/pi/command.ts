type GuardCommand =
  | { name: "status" | "on" | "off" | "reload" }
  | { name: "log"; limit: number }
  | { name: "check"; command: string }
  | { name: "usage"; message: string };

export function parseGuardCommand(args: string): GuardCommand {
  const text = args.trim();
  const [name, ...operands] = text.split(/\s+/).filter(Boolean);

  if (!name) return { name: "status" };

  if (operands.length === 0 && (name === "on" || name === "off" || name === "reload")) {
    return { name };
  }

  if (name === "log") {
    const limit = Number(operands[0] ?? 15);
    if (operands.length <= 1 && Number.isSafeInteger(limit) && limit >= 1 && limit <= 1000) {
      return { name, limit };
    }
    return { name: "usage", message: "usage: /guard log [1..1000]" };
  }

  if (name === "check" && operands.length) {
    return { name, command: text.replace(/^check\s+/, "") };
  }

  return { name: "usage", message: "usage: /guard [on|off|check <cmd>|log [n]|reload]" };
}
