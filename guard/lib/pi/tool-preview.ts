import { extractEdits } from "../files/edits.ts";
import { escapeTerminalText } from "../text/terminal.ts";

const inline = (text: string) => escapeTerminalText(text).replace(/\n/g, "\\n");

export function preview(tool: string, input: Record<string, unknown>): string {
  const cut = (s: string, n: number) => {
    if (s.length <= n) return s;
    const head = Math.ceil(n / 2);
    const tail = n - head;
    return `${s.slice(0, head)}\n… [${s.length - n} chars omitted] …\n${s.slice(-tail)}`;
  };
  if (tool === "bash" || tool === "powershell") return escapeTerminalText(cut(String(input.command ?? ""), 1500));
  if (tool === "edit") {
    const edits = extractEdits(input);
    if (edits) {
      const parts = edits.slice(0, 3).map((e) => `- ${cut(e.oldText, 200)}\n+ ${cut(e.newText, 200)}`);
      return escapeTerminalText(`edit ${inline(cut(String(input.path), 1500))}\n${parts.join("\n")}${edits.length > 3 ? `\n… (${edits.length - 3} more)` : ""}`);
    }
  }
  if (tool === "write" && typeof input.content === "string") {
    const content = input.content;
    return escapeTerminalText(`write ${inline(cut(String(input.path), 1500))} (${content.length} chars)\n${cut(content, 600)}`);
  }
  if (typeof input.path === "string") return escapeTerminalText(`${tool} ${inline(cut(input.path, 1500))}`);
  return escapeTerminalText(`${tool} ${cut(JSON.stringify(input) ?? String(input), 500)}`);
}
