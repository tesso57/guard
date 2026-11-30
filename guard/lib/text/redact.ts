const REDACTED = "[REDACTED]";

const PATTERNS: [RegExp, string | typeof redactAssignmentValues][] = [
  [/-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?(-----END PGP PRIVATE KEY BLOCK-----|$)/g, "[REDACTED PGP PRIVATE KEY]"],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[REDACTED PRIVATE KEY]"],
  [/AGE-SECRET-KEY-(?:PQ-)?1[A-Z0-9]{20,}/gi, "[REDACTED age identity]"],
  [/\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}/g, "[REDACTED sk-…]"],
  [/gh[pousr]_[A-Za-z0-9]{20,}/g, "[REDACTED gh_…]"],
  [/github_pat_[A-Za-z0-9_]{20,}/g, "[REDACTED github_pat_…]"],
  [/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, "[REDACTED AWS key id]"],
  [/\bxox[abprs]-[A-Za-z0-9-]{10,}/g, "[REDACTED slack token]"],
  [/AIza[0-9A-Za-z_-]{35}/g, "[REDACTED google key]"],
  [/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[REDACTED jwt]"],
  [/\b(npm_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,})/g, "[REDACTED token]"],
  [/((?:^|[\s;&|])(?:[a-z_][a-z0-9_]*)?(?:password|passwd|passphrase|secret|token|api_?key|access_?key|private_?key|credentials?|authorization|auth)(?:_(?:value|hash|digest))?=)(?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)|[^\s"'\\&;|])+/gi, redactAssignmentValues],
  [/(--(?:[a-z0-9]+[-_])*(?:password|passwd|passphrase|pass|token|secret|api-?key|access-?key|private-?key|credentials?|authorization|auth)(?:[-_](?:value|hash|digest))?(?:=|\s+))(?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)|[^\s"'\\&;|])+/gi, "$1[REDACTED]"],
  [/(authorization(?:[_-](?:value|hash|digest))?["']?\s*=\s*)(?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)|[^\s"'\\&;|])+/gi, redactAssignmentValues],
  [/((?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|auth)(?:[_-](?:value|hash|digest))?["']?\s*[:=]\s*)("(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$))/gi, '$1"[REDACTED]"'],
  [/((?:password|passwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credentials?|auth)(?:[_-](?:value|hash|digest))?["']?\s*[:=]\s*["']?)(?:\\[\s\S]|[^\s"'\\&;|])+/gi, redactAssignmentValues],
  [/\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}/g, "[REDACTED stripe key]"],
  [/\bhf_[A-Za-z0-9]{20,}/g, "[REDACTED hf token]"],
  [/(aws_secret_access_key\s*[=: ]\s*)[^\s"']+/gi, redactAssignmentValues],
  [/(:\/\/[^\s:/@]+:)[^\s@/]+@/g, "$1[REDACTED]@"],
];

const SECRET_FIELD = /^(?:[a-z0-9]+_)*(?:password|passwd|passphrase|secret|token|api_?key|access_?key|private_?key|authorization|auth|credential|credentials|cookie|set_cookie)(?:_(?:value|hash|digest))?$/i;

const normalizeField = (key: string) => key.trim().replace(/([a-z0-9])([A-Z])/g, "$1_$2").replace(/[-.\s]+/g, "_");
const isSecretField = (key: string) => SECRET_FIELD.test(normalizeField(key));
const COOKIE_FIELD = /^(?:cookie|set_cookie)$/i;
const SIGNED_URL_FIELD = /^(?:sig|signature|jwt|policy|key_pair_id|google_access_id|x_amz_signature|x_amz_credential|x_amz_security_token|x_goog_signature|x_goog_credential)$/i;
const isCookieField = (key: string) => COOKIE_FIELD.test(normalizeField(key));
const DESCRIPTOR_FIELD = /^(?:name|key|field|header|(?:header|field|parameter|param|key)_name)$/i;
const VALUE_FIELD = /^(?:(?:header|field|parameter|param|key)_)?(?:value|values|content|data|raw)(?:_value)?$/i;

type ShellView = { text: string; rawIndexes: number[] };

function shellView(raw: string): ShellView {
  let text = "";
  const rawIndexes: number[] = [];
  for (let i = 0; i < raw.length; i++) {
    if (raw[i] === "\\" && i + 1 < raw.length) i++;
    else if (raw[i] === "'" || raw[i] === '"') continue;
    text += raw[i];
    rawIndexes.push(i);
  }
  return { text, rawIndexes };
}

function queryField(raw: string): string | undefined {
  let decoded = raw.replace(/\+/g, " ");
  for (let pass = 0; pass < 3; pass++) {
    let next: string;
    try { next = decodeURIComponent(decoded); } catch { return undefined; }
    if (next === decoded) return normalizeField(decoded);
    decoded = next;
  }
  return /%[0-9a-f]{2}/i.test(decoded) ? undefined : normalizeField(decoded);
}

function applyRanges(raw: string, ranges: [number, number][]): string {
  if (!ranges.length) return raw;
  ranges.sort((a, b) => a[0] - b[0]);
  let result = "", cursor = 0;
  for (const [start, end] of ranges) {
    if (start < cursor) continue;
    result += raw.slice(cursor, start) + REDACTED;
    cursor = end;
  }
  return result + raw.slice(cursor);
}

function urlRedactionRanges(raw: string): [number, number][] | undefined {
  const view = shellView(raw);
  const ranges: [number, number][] = [];
  const schemeMarker = view.text.indexOf("://");
  const authorityStart = schemeMarker >= 0 ? schemeMarker + 3 : view.text.startsWith("//") ? 2 : undefined;
  let authorityEnd = authorityStart ?? 0;
  if (authorityStart !== undefined) {
    authorityEnd = view.text.length;
    for (const separator of ["/", "?", "#"]) {
      const index = view.text.indexOf(separator, authorityStart);
      if (index >= 0) authorityEnd = Math.min(authorityEnd, index);
    }
    const userinfoEnd = view.text.lastIndexOf("@", authorityEnd - 1);
    if (userinfoEnd >= authorityStart) {
      ranges.push([view.rawIndexes[authorityStart], view.rawIndexes[userinfoEnd]]);
    }
  }

  const queryStart = view.text.indexOf("?", authorityEnd);
  if (queryStart < 0) return ranges;
  const fragmentStart = view.text.indexOf("#", queryStart + 1);
  const queryEnd = fragmentStart < 0 ? view.text.length : fragmentStart;
  let segmentStart = queryStart + 1;
  while (segmentStart <= queryEnd) {
    let segmentEnd = segmentStart;
    while (segmentEnd < queryEnd && view.text[segmentEnd] !== "&" && view.text[segmentEnd] !== ";") segmentEnd++;
    const equals = view.text.indexOf("=", segmentStart);
    if (equals >= segmentStart && equals < segmentEnd) {
      const field = queryField(view.text.slice(segmentStart, equals));
      if (field === undefined) return undefined;
      if (isSecretField(field) || SIGNED_URL_FIELD.test(field)) {
        const rawStart = view.rawIndexes[equals] + 1;
        const rawEnd = segmentEnd < view.text.length ? view.rawIndexes[segmentEnd] : raw.length;
        ranges.push([rawStart, rawEnd]);
      }
    }
    if (segmentEnd === queryEnd) break;
    segmentStart = segmentEnd + 1;
  }
  return ranges;
}

function* urlRanges(text: string): Generator<[number, number]> {
  const startPattern = /\b[a-z][a-z0-9+.-]*:\/\/|(?<![^\s"'=(])(?:\/|\.{1,2}\/)(?=[^\s"'<>|{}]*\?)/gi;
  for (let match = startPattern.exec(text); match; match = startPattern.exec(text)) {
    const start = match.index;
    const outerQuote = start > 0 && (text[start - 1] === "'" || text[start - 1] === '"') ? text[start - 1] : undefined;
    let quote: string | undefined;
    let end = start;
    for (; end < text.length; end++) {
      const char = text[end];
      if (char === "\\" && end + 1 < text.length) { end++; continue; }
      if (outerQuote) {
        if (char === outerQuote) break;
        continue;
      }
      if (char === "'" || char === '"') {
        quote = quote === char ? undefined : quote ?? char;
        continue;
      }
      if (!quote && (/\s/.test(char) || /[<>|{}]/.test(char))) break;
    }
    while (end > start && /[,.!\])]/.test(text[end - 1])) end--;
    yield [start, end];
    startPattern.lastIndex = Math.max(end, match.index + match[0].length);
  }
}

function redactUrls(text: string): string {
  let result = "", cursor = 0;
  for (const [start, end] of urlRanges(text)) {
    const raw = text.slice(start, end);
    const ranges = urlRedactionRanges(raw);
    result += text.slice(cursor, start) + (ranges ? applyRanges(raw, ranges) : "[REDACTED URL]");
    cursor = end;
  }
  return result + text.slice(cursor);
}

function redactedUrlFragmentStarts(text: string): Set<number> {
  const starts = new Set<number>();
  for (const [start, end] of urlRanges(text)) {
    const raw = text.slice(start, end);
    const lastRedaction = urlRedactionRanges(raw)?.at(-1);
    if (!lastRedaction) continue;
    const [valueStart, valueEnd] = lastRedaction;
    if (raw[valueEnd] === "#" && raw.slice(valueStart, valueEnd) === REDACTED) {
      starts.add(start + valueEnd);
    }
  }
  return starts;
}

function redactAssignmentValues(text: string, pattern: RegExp): string {
  let fragmentStarts: Set<number> | undefined;
  let result = "", cursor = 0;
  for (let match = pattern.exec(text); match; match = pattern.exec(text)) {
    const valueStart = match.index + match[1].length;
    const fragmentStart = valueStart + REDACTED.length;
    // Let the assignment pattern scan the fragment separately from the query value.
    if (pattern.lastIndex > fragmentStart && text.startsWith(REDACTED + "#", valueStart)
      && (fragmentStarts ??= redactedUrlFragmentStarts(text)).has(fragmentStart)) {
      pattern.lastIndex = fragmentStart;
    }
    result += text.slice(cursor, valueStart) + REDACTED;
    cursor = pattern.lastIndex;
  }
  return result + text.slice(cursor);
}

function redactShellEncodedUrl(text: string): string {
  const normalized = shellView(text).text;
  if (normalized === text || redactUrls(normalized) === normalized) return text;
  return "[REDACTED SHELL-ENCODED URL]";
}

function redactCookieHeaders(text: string): string {
  let out = text.replace(/'(\s*(?:set-cookie|cookie)[\t ]*:[\t ]*)(?:\\[\s\S]|[^'\\])*(?:'|$)|"(\s*(?:set-cookie|cookie)[\t ]*:[\t ]*)(?:\\[\s\S]|[^"\\])*(?:"|$)/gi,
    (_whole, single: string | undefined, double: string | undefined) =>
      single !== undefined ? `'${single}[REDACTED]'` : `"${double}[REDACTED]"`);
  out = out.replace(/(^|[\r\n])([\t ]*(?:set-cookie|cookie)[\t ]*:[\t ]*)[^\r\n]*/gi, "$1$2[REDACTED]");
  out = out.replace(/(^|[\s;&|])((?:-[Hh][\t ]*|--header(?:=|[\t ]+))(?:set-cookie|cookie)[\t ]*:[\t ]*)[^\s;&|]+/gi,
    "$1$2[REDACTED]");
  const view = shellView(out);
  for (const match of view.text.matchAll(/\b(?:set-cookie|cookie)[\t ]*:[\t ]*(?!\[REDACTED\])\S/gi)) {
    const colon = view.text.indexOf(":", match.index);
    const rawName = out.slice(view.rawIndexes[match.index], view.rawIndexes[colon]);
    if (/["'\\]/.test(rawName)) return "[REDACTED COOKIE HEADER]";
  }
  return out;
}

function yamlKey(double: string | undefined, single: string | undefined, plain: string | undefined): string | undefined {
  if (double !== undefined) {
    try { return JSON.parse(`"${double}"`); } catch { return undefined; }
  }
  return single !== undefined ? single.replace(/''/g, "'") : plain;
}

function yamlDescriptorIsSecret(line: string): boolean | undefined {
  const match = /^(?:\?[ \t]+)?(?:(?:(?:!<[^>\r\n]+>|![^\s,\[\]{}]+)|&[a-z0-9_-]+)(?:[ \t\r\n]|#[^\r\n]*(?:\r?\n|$))+)*(?:"((?:\\[^\r\n]|[^"\\\r\n])*)"|'((?:''|[^'\r\n])*)'|([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+)*))(?:[ \t\r\n]|#[^\r\n]*(?:\r?\n|$))*:[ \t]*([\s\S]*?)\r?$/i.exec(line);
  if (!match) return undefined;
  const key = yamlKey(match[1], match[2], match[3]);
  if (key === undefined) return true;
  if (!DESCRIPTOR_FIELD.test(normalizeField(key))) return undefined;
  const raw = match[4].replace(/[ \t]+#.*$/, "").trim();
  let value: string | undefined;
  if (raw.startsWith('"')) {
    try { value = JSON.parse(raw); } catch {   }
  } else if (raw.startsWith("'") && raw.endsWith("'")) value = raw.slice(1, -1).replace(/''/g, "'");
  else if (/^[a-z0-9_. -]+$/i.test(raw)) value = raw;
  return value === undefined || isSecretField(value);
}

function namedYamlValueIsSecret(lines: string[], start: number, end: number, baseIndent: number, beginsItem: boolean, budget: { remaining: number }): boolean {
  const scan = (position: number, direction: -1 | 1): boolean => {
    for (let i = position; i >= 0 && i < lines.length; i += direction) {
      if (--budget.remaining < 0) return true;
      const line = lines[i];
      if (/^[ \t]*(?:#.*)?\r?$/.test(line)) continue;
      const indent = /^[ \t]*/.exec(line)![0].length;
      const rest = line.slice(indent);
      const item = /^-[ \t]+/.exec(rest);
      if (item && indent < baseIndent) {
        if (direction > 0 || indent + item[0].length !== baseIndent) break;
        return yamlDescriptorIsSecret(rest.slice(item[0].length)) === true;
      }
      if (indent < baseIndent || (item && indent <= baseIndent)) break;
      if (indent > baseIndent) continue;
      if (yamlDescriptorIsSecret(rest) === true) return true;
    }
    return false;
  };
  return (!beginsItem && scan(start - 1, -1)) || scan(end + 1, 1);
}

function flowRedactionRanges(text: string): [number, number][] {
  if (!text.includes("{")) return [];
  type Frame = { start: number; fieldStart: number; fields: [number, number][]; brackets: number; tokenStart: boolean; colonSeen: boolean[]; quotedKey: boolean[] };
  const stack: Frame[] = [];
  const ranges: [number, number][] = [];
  let quote: "'" | '"' | undefined;
  let comment = false;
  let fieldsSeen = 0;
  const inspect = (frame: Frame, end: number) => {
    frame.fields.push([frame.fieldStart, end]);
    const values: [number, number][] = [];
    let secretName = false;
    for (const [start, stop] of frame.fields) {
      if (++fieldsSeen > 50_000) { ranges.push([stack[0]?.start ?? frame.start, text.length]); return false; }
      const raw = text.slice(start, stop);
      const field = /^((?:(?:[ \t\r\n]+)|(?:#[^\r\n]*(?:\r?\n|$)))*)(?:\?[ \t]+)?(?:(?:(?:!<[^>\r\n]+>|![^\s,\[\]{}]+)|&[a-z0-9_-]+)(?:[ \t\r\n]|#[^\r\n]*(?:\r?\n|$))+)*(?:"((?:\\[^\r\n]|[^"\\\r\n])*)"|'((?:''|[^'\r\n])*)'|([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+)*))((?:[ \t\r\n]|#[^\r\n]*(?:\r?\n|$))*:[ \t\r\n]*)([\s\S]*)$/i.exec(raw);
      if (!field) continue;
      const key = yamlKey(field[2], field[3], field[4]);
      if (key === undefined) { ranges.push([frame.start, Math.min(end + 1, text.length)]); return true; }
      const valueStart = stop - field[6].length;
      if (valueStart === stop) continue;
      if (isSecretField(key)) ranges.push([valueStart, stop]);
      if (VALUE_FIELD.test(normalizeField(key))) values.push([valueStart, stop]);
      if (DESCRIPTOR_FIELD.test(normalizeField(key)) && yamlDescriptorIsSecret(raw.slice(field[1].length).trim()) === true) secretName = true;
    }
    if (secretName) ranges.push(...values);
    return true;
  };
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    if (!stack.length) {
      if (char === "{") stack.push({ start: i, fieldStart: i + 1, fields: [], brackets: 0, tokenStart: true, colonSeen: [false], quotedKey: [false] });
      continue;
    }
    if (comment) { if (char === "\n") comment = false; continue; }
    if (quote) {
      if (quote === '"' && char === "\\") { i++; continue; }
      if (quote === "'" && char === "'" && text[i + 1] === "'") { i++; continue; }
      if (char === quote) quote = undefined;
      continue;
    }
    const frame = stack.at(-1)!;
    if ((char === '"' || char === "'") && frame.tokenStart) {
      if (!frame.colonSeen[frame.brackets]) frame.quotedKey[frame.brackets] = true;
      quote = char;
      frame.tokenStart = false;
      continue;
    }
    if (char === "#" && /\s/.test(text[i - 1] ?? "")) { comment = true; continue; }
    if (frame.tokenStart && (char === "!" || char === "&")) {
      if (char === "!" && text[i + 1] === "<") {
        const end = text.indexOf(">", i + 2);
        if (end < 0) { ranges.push([stack[0].start, text.length]); stack.length = 0; break; }
        i = end;
        continue;
      }
      while (i + 1 < text.length && !/[\s,\[\]{}]/.test(text[i + 1])) i++;
      continue;
    }
    if (char === "{") {
      if (stack.length >= 32) { ranges.push([stack[0].start, text.length]); stack.length = 0; break; }
      frame.tokenStart = false;
      stack.push({ start: i, fieldStart: i + 1, fields: [], brackets: 0, tokenStart: true, colonSeen: [false], quotedKey: [false] });
      continue;
    }
    if (char === "}") {
      stack.pop();
      if (!inspect(frame, i)) { stack.length = 0; break; }
    } else if (char === "[") { frame.brackets++; frame.colonSeen.push(false); frame.quotedKey.push(false); frame.tokenStart = true; }
    else if (char === "]") {
      if (frame.brackets > 0) { frame.brackets--; frame.colonSeen.pop(); frame.quotedKey.pop(); }
      frame.tokenStart = false;
    }
    else if (char === ",") {
      if (frame.brackets === 0) { frame.fields.push([frame.fieldStart, i]); frame.fieldStart = i + 1; }
      frame.colonSeen[frame.brackets] = false;
      frame.quotedKey[frame.brackets] = false;
      frame.tokenStart = true;
    } else if (char === ":") {
      const next = text[i + 1] ?? "";
      if (!frame.colonSeen[frame.brackets] && (frame.quotedKey[frame.brackets] || !next || /[\s,\[\]{}]/.test(next))) {
        frame.colonSeen[frame.brackets] = true;
        frame.tokenStart = true;
      } else frame.tokenStart = false;
    }
    else if (!/\s/.test(char)) frame.tokenStart = false;
  }
  while (stack.length) if (!inspect(stack.pop()!, text.length)) break;
  if (!ranges.length) return [];
  ranges.sort((a, b) => a[0] - b[0]);
  const merged: [number, number][] = [];
  for (const [start, end] of ranges) {
    const previous = merged.at(-1);
    if (previous && start <= previous[1]) previous[1] = Math.max(previous[1], end);
    else merged.push([start, end]);
  }
  return merged;
}

function redactFlowMappings(text: string): string {
  const ranges = flowRedactionRanges(text);
  let result = "", cursor = 0;
  for (const [start, end] of ranges) {
    result += `${text.slice(cursor, start)}"[REDACTED]"`;
    cursor = end;
  }
  return result + text.slice(cursor);
}

function yamlValueEnd(lines: string[], start: number, baseIndent: number, budget: { remaining: number }, allowIndentlessSequence = false): number {
  let end = start;
  while (end + 1 < lines.length) {
    if (--budget.remaining < 0) break;
    const next = lines[end + 1];
    if (!/^[ \t]*\r?$/.test(next)) {
      const indent = /^[ \t]*/.exec(next)![0].length;
      if (indent < baseIndent || (indent === baseIndent && !(allowIndentlessSequence && /^-(?:[ \t]|\r?$)/.test(next.slice(indent))))) break;
    }
    end++;
  }
  return end;
}

function redactYamlBlocks(text: string, flowRanges: [number, number][]): string {
  if (!text.includes("\n") || !text.includes(":")) return text;
  const lines = text.split("\n");
  let offset = 0;
  const lineOffsets = lines.map((line) => { const current = offset; offset += line.length + 1; return current; });
  const coveredByFlow = (position: number) => {
    let lo = 0, hi = flowRanges.length;
    while (lo < hi) {
      const mid = Math.floor((lo + hi) / 2);
      if (flowRanges[mid][0] <= position) lo = mid + 1;
      else hi = mid;
    }
    return lo > 0 && position < flowRanges[lo - 1][1];
  };
  const result: string[] = [];
  const budget = { remaining: 50_000 };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    result.push(line);
    const header = /^([ \t]*)(?:-([ \t]+))?(?:(?:(?:!<[^>\r\n]+>|![^\s,\[\]{}]+)|&[a-z0-9_-]+)[ \t]+)*(?:"((?:\\[^\r\n]|[^"\\\r\n])*)"|'((?:''|[^'\r\n])*)'|([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+)*))[ \t]*:[ \t]*(?:(?:![^ \t\r\n]+|&[a-z0-9_-]+)[ \t]+)*[|>](?:[+-]?[1-9]?|[1-9][+-]?)[ \t]*(?:#[^\r\n]*)?\r?$/i.exec(line);
    if (!header) {
      const scalar = /^([ \t]*)(?:-([ \t]+))?(?:(?:(?:!<[^>\r\n]+>|![^\s,\[\]{}]+)|&[a-z0-9_-]+)[ \t]+)*(?:"((?:\\[^\r\n]|[^"\\\r\n])*)"|'((?:''|[^'\r\n])*)'|([a-z0-9_.-]+(?:[ \t]+[a-z0-9_.-]+)*))([ \t]*:[ \t]*)(.*?)(\r?)$/i.exec(line);
      if (!scalar) continue;
      const valuePosition = lineOffsets[i] + line.length - scalar[7].length - scalar[8].length;
      if (coveredByFlow(valuePosition)) continue;
      const key = yamlKey(scalar[3], scalar[4], scalar[5]);
      const secretKey = key === undefined || isSecretField(key);
      if (!secretKey && !VALUE_FIELD.test(normalizeField(key))) continue;
      const baseIndent = scalar[1].length + (scalar[2] === undefined ? 0 : 1 + scalar[2].length);
      const noInlineValue = !scalar[7].trim() || scalar[7].trimStart().startsWith("#");
      const end = yamlValueEnd(lines, i, baseIndent, budget, noInlineValue);
      if (noInlineValue && budget.remaining >= 0 && !lines.slice(i + 1, end + 1).some((part) => !/^[ \t]*\r?$/.test(part))) continue;
      if (!secretKey && budget.remaining >= 0 && !namedYamlValueIsSecret(lines, i, end, baseIndent, scalar[2] !== undefined, budget)) continue;
      const prefix = line.slice(0, line.length - scalar[7].length - scalar[8].length);
      result[result.length - 1] = `${prefix}${/[ \t]$/.test(prefix) ? "" : " "}[REDACTED]${scalar[8]}`;
      while (i + 1 < lines.length) {
        const next = lines[i + 1];
        if (/^[ \t]*\r?$/.test(next)) { result.push(next); i++; continue; }
        const indent = /^[ \t]*/.exec(next)![0].length;
        if (indent < baseIndent || (indent === baseIndent && !(noInlineValue && /^-(?:[ \t]|\r?$)/.test(next.slice(indent))))) break;
        i++;
      }
      continue;
    }
    const key = yamlKey(header[3], header[4], header[5]);
    const baseIndent = header[1].length + (header[2] === undefined ? 0 : 1 + header[2].length);
    if (key !== undefined && !isSecretField(key)) {
      if (!VALUE_FIELD.test(normalizeField(key))) continue;
      const end = yamlValueEnd(lines, i, baseIndent, budget);
      if (budget.remaining >= 0 && !namedYamlValueIsSecret(lines, i, end, baseIndent, header[2] !== undefined, budget)) continue;
    }
    let masked = false;
    while (i + 1 < lines.length) {
      const next = lines[i + 1];
      if (/^[ \t]*\r?$/.test(next)) {
        result.push(next);
        i++;
        continue;
      }
      const indent = /^[ \t]*/.exec(next)![0];
      if (indent.length <= baseIndent) break;
      if (!masked) {
        result.push(`${indent}[REDACTED]${next.endsWith("\r") ? "\r" : ""}`);
        masked = true;
      }
      i++;
    }
  }
  return result.join("\n");
}

function yamlReferences(text: string): { anchors: Set<string>; aliases: Map<string, number> } {
  const anchors = new Set<string>();
  const aliases = new Map<string, number>();
  for (const match of text.matchAll(/(?:^|[\s:[,{])([&*])([^\s,\[\]{}#]+)/g)) {
    if (match[1] === "&") anchors.add(match[2]);
    else aliases.set(match[2], (aliases.get(match[2]) ?? 0) + 1);
  }
  return { anchors, aliases };
}

export function redactString(s: string): string {
  if (/(?:^|[\r\n{,])[ \t]*(?:-[ \t]+)?(?:\?[ \t]+)?(?:(?:(?:!<[^>\r\n]+>|![^\s,\[\]{}]+)|&[a-z0-9_-]+)[ \t]+)*(?:<<|"<<"|'<<')(?:[ \t\r\n]|#[^\r\n]*(?:\r?\n|$))*:(?=[ \t\r\n\[\]{},]|$)/im.test(s)) {
    return "[REDACTED YAML merge]";
  }
  if (/^[ \t]*(?:-[ \t]+)?\?[ \t]+[^\r\n]+\r?\n(?:[ \t]*(?:#[^\r\n]*)?\r?\n)*[ \t]*:(?:[ \t]|\r?$)/m.test(s)) {
    return "[REDACTED explicit YAML mapping]";
  }
  let out = redactFlowMappings(redactYamlBlocks(s, flowRedactionRanges(s))).replace(/'(\s*(?:proxy-)?authorization[\t ]*:[\t ]*)(?:\\[\s\S]|[^'\\])*(?:'|$)|"(\s*(?:proxy-)?authorization[\t ]*:[\t ]*)(?:\\[\s\S]|[^"\\])*(?:"|$)|(\b(?:proxy-)?authorization["']?[\t ]*:)[\t ]*[^\r\n]+/gi,
    (_whole, single: string | undefined, double: string | undefined, raw: string | undefined) =>
      single !== undefined ? `'${single}[REDACTED]'` : double !== undefined ? `"${double}[REDACTED]"` : `${raw} [REDACTED]`);
  out = out.replace(/((?:^|\s)(?:-[uU]\s*|--(?:proxy-)?user(?:=|\s+)))((?:\\[\s\S]|"(?:\\[\s\S]|[^"\\])*(?:"|$)|'(?:\\[\s\S]|[^'\\])*(?:'|$)|[^\s"'\\&;|])+)/g,
    (whole, option: string, value: string) => /[:"']/.test(value) ? `${option}[REDACTED]` : whole);
  out = redactUrls(redactCookieHeaders(out));
  out = redactShellEncodedUrl(out);
  for (const [pattern, replacement] of PATTERNS) {
    out = typeof replacement === "string" ? out.replace(pattern, replacement) : replacement(out, pattern);
  }
  if (s.includes("&") && s.includes("*")) {
    const before = yamlReferences(s);
    const after = yamlReferences(out);
    for (const [name, count] of before.aliases) {
      if (before.anchors.has(name) && (after.aliases.get(name) ?? 0) < count) return "[REDACTED YAML alias]";
    }
  }
  return out;
}

export function uniqueKey(obj: Record<string, unknown>, key: string, nextIndexes?: Map<string, number>): string {
  let index = nextIndexes?.get(key) ?? 1;
  let candidate = index === 1 ? key : `${key} [${index}]`;
  while (Object.hasOwn(obj, candidate)) candidate = `${key} [${++index}]`;
  nextIndexes?.set(key, index + 1);
  return candidate;
}

export function redact<T>(v: T): T {
  if (typeof v === "string") return redactString(v) as T;
  if (Array.isArray(v)) {
    if (v.length === 2 && typeof v[0] === "string" && isCookieField(v[0])) {
      return [redact(v[0]), v[1] == null ? v[1] : "[REDACTED]"] as T;
    }
    return v.map(redact) as T;
  }
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = Object.create(null);
    const nextIndexes = new Map<string, number>();
    const entries = Object.entries(v);
    const secretDescriptor = entries.some(([k, x]) => DESCRIPTOR_FIELD.test(normalizeField(k)) && typeof x === "string" && isSecretField(x));
    for (const [k, x] of entries) {
      const secretValue = isSecretField(k) || (secretDescriptor && VALUE_FIELD.test(normalizeField(k)));
      out[uniqueKey(out, redactString(k), nextIndexes)] = secretValue && x != null ? "[REDACTED]" : redact(x);
    }
    return out as T;
  }
  return v;
}
