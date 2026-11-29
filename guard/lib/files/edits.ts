import { MAX_FILE_BYTES } from "./read.ts";

export type TextEdit = { oldText: string; newText: string };
const MAX_SEARCH_CHARS = 100_000_000;

function fuzzyComparable(text: string): string {
  return text.normalize("NFKC").split("\n").map((line) => line.trimEnd()).join("\n")
    .replace(/[\u2018\u2019\u201A\u201B]/g, "'")
    .replace(/[\u201C\u201D\u201E\u201F]/g, '"')
    .replace(/[\u2010\u2011\u2012\u2013\u2014\u2015\u2212]/g, "-")
    .replace(/[\u00A0\u2002-\u200A\u202F\u205F\u3000]/g, " ");
}

export function extractEdits(input: any): TextEdit[] | undefined {
  // A raw peer call can include extra top-level edits. Its result is unknown.
  if (typeof input?.oldText === "string" && typeof input?.newText === "string") return undefined;

  let value = input?.edits;
  if (typeof value === "string") {
    try { value = JSON.parse(value); } catch { return undefined; }
  }
  if (value && !Array.isArray(value) && typeof value === "object") value = [value];
  const edits = Array.isArray(value) ? [...value] : [];
  if (!edits.length || !edits.every((e) => typeof e?.oldText === "string" && typeof e?.newText === "string")) return undefined;
  return edits.map((e) => ({ oldText: e.oldText, newText: e.newText }));
}

function normalizeNewlines(text: string): string {
  return text.replace(/\r\n?/g, "\n");
}

type Replacement = { start: number; end: number; text: string };

function planEdits(base: string, edits: TextEdit[], prefixLength: number): Replacement[] | undefined {
  const fuzzyBase = fuzzyComparable(base);
  if (edits.length * (base.length + fuzzyBase.length) > MAX_SEARCH_CHARS) return undefined;
  const replacements: Replacement[] = [];
  let removed = 0, added = 0;
  for (const edit of edits) {
    const oldText = normalizeNewlines(edit.oldText);
    if (!oldText) return undefined;
    const start = base.indexOf(oldText);
    if (start < 0 || base.indexOf(oldText, start + 1) >= 0) return undefined;
    const fuzzyOld = fuzzyComparable(oldText);
    const fuzzyStart = fuzzyBase.indexOf(fuzzyOld);
    if (!fuzzyOld || fuzzyStart < 0 || fuzzyBase.indexOf(fuzzyOld, fuzzyStart + 1) >= 0) return undefined;
    const text = normalizeNewlines(edit.newText);
    added += text.length;
    removed += oldText.length;
    if (added >= MAX_FILE_BYTES + base.length) return undefined;
    replacements.push({ start, end: start + oldText.length, text });
  }
  replacements.sort((a, b) => a.start - b.start);
  if (replacements.some((r, i) => i > 0 && replacements[i - 1].end > r.start)) return undefined;
  if (base.length - removed + added + prefixLength >= MAX_FILE_BYTES) return undefined;
  return replacements;
}

export function predictEdits(content: string, input: any): string | undefined {
  const edits = extractEdits(input);
  if (!edits) return undefined;
  const bom = content.startsWith("\uFEFF") ? "\uFEFF" : "";
  const raw = bom ? content.slice(1) : content;
  const base = normalizeNewlines(raw);
  const replacements = planEdits(base, edits, bom.length);
  if (!replacements) return undefined;
  const parts: string[] = [];
  let cursor = 0;
  for (const replacement of replacements) {
    parts.push(base.slice(cursor, replacement.start), replacement.text);
    cursor = replacement.end;
  }
  parts.push(base.slice(cursor));
  const result = parts.join("");
  if (result === base) return undefined;

  const crlf = raw.indexOf("\r\n") >= 0 && raw.indexOf("\r\n") === raw.indexOf("\n") - 1;
  const final = bom + (crlf ? result.replace(/\n/g, "\r\n") : result);
  return Buffer.byteLength(final, "utf8") < MAX_FILE_BYTES ? final : undefined;
}
