import { existsSync, lstatSync, opendirSync, readlinkSync, statSync } from "node:fs";
import { homedir, userInfo } from "node:os";
import { basename, delimiter, dirname, isAbsolute, join, matchesGlob, normalize, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { ExtensionContext } from "@earendil-works/pi-coding-agent";
import type { Config } from "../../lib/config/index.ts";
import { predictEdits } from "../../lib/files/edits.ts";
import { MAX_FILE_BYTES, readBoundedText } from "../../lib/files/read.ts";
import { AGENT_DIR } from "../../lib/pi/paths.ts";
import { analyzeShell, commandArgv, commandPrograms, nonFlags, optionValue, type ShellAnalysis } from "../../lib/shellparser/index.ts";
import type { Inspection, ToolCallData } from "../domain/inspection.ts";
import { collectHistory, type SessionHistory } from "../model/inspection.ts";

type InputPaths = { reads: string[]; writes: string[] };
type InputInspection = { input: ToolCallData["input"]; paths: InputPaths; withheld: boolean };
type CollectedContext = { context: Omit<Inspection, "sessionId" | "executionSettings" | "fingerprint" | "writes">; paths: InputPaths };
type ExecutionFile =
  | [path: string, resolved: string]
  | [path: string, resolved: string, dev: number, ino: number, mode: number, size: number, mtimeMs: number, ctimeMs: number, nlink: number];
type ExecutionContext = { environment: [name: string, value: string | undefined][]; files: ExecutionFile[] };
type ReadContext = { context: CollectedContext["context"]; execution: ExecutionContext; writes: string[] };
type ShellCommand = ShellAnalysis["commands"][number];
type ShellCommandPaths = { s: ShellCommand; a: string[]; bases: string[]; dirs: string[] };

const SCRIPT_RUNNERS = new Set([
  "npm", "pnpm", "yarn", "bun", "npx", "make", "gmake", "just", "pytest", "tox", "nox", "cargo", "go", "gradle", "gradlew", "mvn", "rake", "bundle",
  "deno", "uv", "poetry", "turbo", "nx", "jest", "vitest", "pre-commit", "docker", "docker-compose",
  "python", "python3", "node", "ruby", "perl", "php", "sh", "bash", "zsh",
]);

const SEARCH_COMMANDS = new Set(["grep", "egrep", "fgrep", "rg"]);

function isSearchCommand(command: ShellCommand): boolean {
  return command.name !== null && SEARCH_COMMANDS.has(command.name);
}

function isRegularFile(p: string): boolean {
  try {
    const st = statSync(p);
    return st.isFile();
  } catch {
    return false;
  }
}

function inspectInput(call: ToolCallData, cwd: string, roots: string[], parsed: ShellAnalysis | undefined = shellInput(call)): InputInspection {
  const withheld = (note: string, paths: InputPaths = { reads: [], writes: [] }, privatePaths: string[] = []): InputInspection =>
    ({ input: { paths: privatePaths, note }, paths, withheld: true });

  if ((parsed && !parsed.ok) || hasUninspectedToolInput(call.name, call.input)) {
    return withheld("Arguments could not be inspected");
  }

  const paths = inputPaths(call.name, call.input, cwd, parsed);
  const embedded: string[] = [];
  if (parsed?.dynamic) for (const word of parsed.commands.filter(command => !isSearchCommand(command)).flatMap(({ argv }) => argv)) {
    for (const match of word.matchAll(/(['"])([\s\S]*?)\1/g)) {
      if (embedded.length >= 128) return withheld("Arguments could not be inspected", paths);
      embedded.push(...pathVariants(cwd, match[2]));
    }
  }
  const privatePaths = [...new Set([...paths.reads, ...paths.writes, ...embedded])]
    .filter(path => sensitiveReason(path) || protectedReason(path, roots) || isHardLinked(path));
  if (privatePaths.length) return withheld("Arguments involve a sensitive or protected file", paths, privatePaths);
  return { input: call.input, paths, withheld: false };
}

function shellInput(call: ToolCallData): ShellAnalysis | undefined {
  return call.name === "bash" ? analyzeShell(String(call.input.command ?? "")) : undefined;
}

type FileScope = { cwd: string; realCwd: string; roots: string[] };

function planPeerWrites(
  peers: ToolCallData[], cwd: string, canRead: (target: string) => boolean, maxAttachedFiles: number,
): { virtual: Map<string, string>; unknownEdits: Set<string> } {
  const virtual = new Map<string, string>();
  const unknownEdits = new Set<string>();
  const concurrentPaths = new Map<string, string[]>();
  for (const s of peers) {
    const path = piString(s.input?.path);
    const p = path === undefined ? undefined : resolvePath(cwd, path);
    if (!p || (s.name !== "write" && s.name !== "edit")) continue;
    const target = realPath(p);
    const aliases = concurrentPaths.get(target);
    if (aliases) {
      aliases.push(p);
      for (const alias of aliases) { virtual.delete(alias); unknownEdits.add(alias); }
      continue;
    }
    concurrentPaths.set(target, [p]);
    if (s.name === "write") {
      const content = piString(s.input.content);
      if (content !== undefined && Buffer.byteLength(content, "utf8") < MAX_FILE_BYTES) {
        virtual.set(p, content);
        unknownEdits.delete(p);
      } else {
        virtual.delete(p);
        unknownEdits.add(p);
      }
      continue;
    }

    if (concurrentPaths.size > maxAttachedFiles) {
      unknownEdits.add(p);
      continue;
    }

    const before = unknownEdits.has(p) ? undefined : virtual.get(p) ?? readBoundedText(p, canRead);
    const after = before === undefined || before.length >= MAX_FILE_BYTES ? undefined : predictEdits(before, s.input);
    if (after === undefined) {
      virtual.delete(p);
      unknownEdits.add(p);
    } else {
      virtual.set(p, after);
    }
  }
  return { virtual, unknownEdits };
}

function collectAttachments(
  parsed: ShellAnalysis | undefined, peers: ToolCallData[], scope: FileScope,
  touched: ReadonlySet<string>, maxAttachedFiles: number,
): Inspection["attachments"] {
  if (!parsed) return { files: {}, incomplete: false };

  const canRead = (target: string): boolean =>
    isInsideExact(target, scope.realCwd) && !sensitiveReason(target) && !protectedReason(target, scope.roots);
  const { virtual, unknownEdits } = planPeerWrites(peers, scope.cwd, canRead, maxAttachedFiles);
  const attached = new Map<string, string>();
  let attachmentsIncomplete = false;
  const attach = (p: string, fromDisk: boolean = false, mustInspect: boolean = false): void => {
    if (attached.has(p)) return;
    if (attached.size >= maxAttachedFiles && (virtual.has(p) || unknownEdits.has(p) || touched.has(p) || fromDisk)) {
      attachmentsIncomplete = true;
      return;
    }
    const record = (text: string): void => {
      if (attached.size >= maxAttachedFiles) { attachmentsIncomplete = true; return; }
      attached.set(p, text);
    };
    if (isHardLinked(p)) {
      record("[contents withheld by guard: file has multiple hard links]");
      if (mustInspect) attachmentsIncomplete = true;
      return;
    }
    if (sensitiveReason(p) || protectedReason(p, scope.roots)) {
      record("[contents withheld by guard: file likely holds secrets]");
      if (mustInspect) attachmentsIncomplete = true;
      return;
    }
    if (unknownEdits.has(p)) {
      record("[contents unknown: concurrent edits could not be predicted]");
      attachmentsIncomplete = true;
      return;
    }
    const shouldRead = touched.has(p) || fromDisk;
    if ((virtual.has(p) || shouldRead) && !isInsideExact(realPath(p), scope.realCwd)) {
      record("[contents withheld by guard: target is outside the working directory]");
      if (mustInspect) attachmentsIncomplete = true;
      return;
    }
    if (virtual.has(p)) {
      record(`[proposed contents from a concurrent call; execution order is not guaranteed]\n${virtual.get(p)!}`);
      return;
    }
    if (shouldRead && isRegularFile(p)) {
      try {
        if (statSync(p).size >= MAX_FILE_BYTES) {
          attachmentsIncomplete = true;
          return;
        }
      } catch {
        attachmentsIncomplete = true;
        return;
      }
    }
    const text = shouldRead ? readBoundedText(p, canRead) : undefined;
    if (text !== undefined) record(text);
    else if (shouldRead && isRegularFile(p)) attachmentsIncomplete = true;
  };
  const versionQuery = (a: string[]): boolean => a.length === 2 && !a[0].includes("/") && /^(--version|-V|--help)$/.test(a[1]);
  const runsScripts = parsed.commands.some(({ argv: a }) => !versionQuery(a) && (SCRIPT_RUNNERS.has(commandArgv(a)[0]) || (a[0] ?? "").includes("/")));
  for (const tok of parsed.commands.flatMap(({ argv }) => argv)) {
    const p = resolvePath(scope.cwd, tok);
    const mustInspect = runsScripts && isRegularFile(p);
    attach(p, mustInspect, mustInspect);
  }
  if (runsScripts) {
    let candidates = 0;
    candidateScan: for (const paths of [virtual.keys(), unknownEdits.values(), touched.values()]) for (const p of paths) {
      if (!isInsideExact(p, scope.cwd)) continue;
      if (++candidates > 256) { attachmentsIncomplete = true; break candidateScan; }
      attach(p, false, true);
      if (attachmentsIncomplete) break candidateScan;
    }
    if (!attachmentsIncomplete) for (const p of recentlyChangedFiles(scope.cwd)) {
      attach(p, true);
      if (attachmentsIncomplete) break;
    }
  }
  return { files: Object.fromEntries(attached), incomplete: attachmentsIncomplete };
}

function inspectHistory(
  history: SessionHistory, scope: FileScope, maxToolCalls: number,
): Pick<Inspection, "userMessages" | "history" | "peers"> {
  let incomplete = false;
  const forJudge = (previous: ToolCallData): ToolCallData => {
    const checked = inspectInput(previous, scope.cwd, scope.roots);
    incomplete ||= checked.withheld;
    return { ...previous, input: checked.input };
  };

  const calls = history.calls.map(forJudge);
  const peers = history.peers.slice(0, maxToolCalls).map(forJudge);
  return {
    userMessages: history.userMessages,
    history: { calls, incomplete: incomplete || history.peers.length > peers.length },
    peers,
  };
}

function collectContext(
  ctx: Pick<ExtensionContext, "cwd" | "sessionManager">, call: ToolCallData, cfg: Pick<Config, "context">, sessionDir: string,
  parsed: ShellAnalysis | undefined, touched: ReadonlySet<string>, maxAttachedFiles: number,
): CollectedContext {
  const cwd = ctx.cwd;
  const realCwd = realPath(cwd);
  const history = collectHistory(ctx.sessionManager.getBranch(), call.id, cfg.context);
  const scope = { cwd, realCwd, roots: protectedRoots(cwd, sessionDir) };
  const attachments = collectAttachments(parsed, history.peers, scope, touched, maxAttachedFiles);
  const conversation = inspectHistory(history, scope, cfg.context.toolCalls);
  const checked = inspectInput(call, cwd, scope.roots, parsed);
  return {
    context: {
      input: checked.input,
      cwd,
      inputWithheld: checked.withheld,
      userMessages: conversation.userMessages,
      history: conversation.history,
      attachments,
      peers: conversation.peers,
    },
    paths: checked.paths,
  };
}

export function readContext(
  ctx: Pick<ExtensionContext, "cwd" | "sessionManager">, call: ToolCallData, cfg: Pick<Config, "context">,
  sessionDir: string, touched: ReadonlySet<string>, maxAttachedFiles: number,
): ReadContext {
  clearPathCache();
  const parsed = shellInput(call);
  const { context, paths } = collectContext(ctx, call, cfg, sessionDir, parsed, touched, maxAttachedFiles);
  const execution = executionContext(call.name, ctx.cwd, [...paths.reads, ...paths.writes], parsed);
  return { context, execution, writes: paths.writes };
}

const HOME = normalize(homedir());
const UNICODE_SPACES = /[   -​  　﻿]/g;

function expandHome(p: string): string {
  if (p === "~") return HOME;
  if (p.startsWith("~/")) return join(HOME, p.slice(2));
  return p.replace(/^\$HOME(?=\/|$)/, HOME).replace(/^\$\{HOME\}(?=\/|$)/, HOME);
}

function normalizeInput(p: string): string {
  let q = p.replace(UNICODE_SPACES, " ");
  if (q.startsWith("@")) q = q.slice(1);
  q = expandHome(q);
  if (/^file:\/\//i.test(q)) {
    try {
      q = fileURLToPath(q);
    } catch {
      return `/__guard_unparseable_file_url__/${q}`;
    }
  }
  return q;
}

function resolvePath(cwd: string, p: string): string {
  const q = normalizeInput(p);
  return normalize(isAbsolute(q) ? q : resolve(cwd, q)).replace(/(.)\/+$/, "$1");
}

const realCache = new Map<string, string>();
const memoCache = new Map<string, unknown>();
let globBudget = 8;
let globSpent = 0;
const GLOB_TIME_BUDGET = 300;

function clearPathCache(): void {
  realCache.clear();
  memoCache.clear();
  globBudget = 8;
  globSpent = 0;
}

function timedGlob(pattern: string, cwd: string): { list: string[]; truncated: boolean } {
  const t = Date.now();
  const p = simplifyBrackets(pattern);
  try {
    const abs = isAbsolute(p);
    let current = [abs ? "/" : cwd];
    let seen = 0;
    let truncated = false;
    for (const seg of p.split("/").filter((x) => x && x !== ".")) {
      const next: string[] = [];
      if (!/[*?[]/.test(seg)) {
        for (const d of current) next.push(join(d, seg));
      } else {
        for (const d of current) {
          let directory: import("node:fs").Dir;
          try {
            directory = opendirSync(d);
          } catch (error: any) {
            if (error?.code !== "ENOENT" && error?.code !== "ENOTDIR") truncated = true;
            continue;
          }
          try {
            for (;;) {
              let entry: import("node:fs").Dirent | null;
              try { entry = directory.readSync(); } catch { truncated = true; break; }
              if (!entry) break;
              if (++seen > 20_000 || globSpent + Date.now() - t > GLOB_TIME_BUDGET) {
                truncated = true;
                break;
              }
              const name = entry.name;
              if (name.startsWith(".") && !seg.startsWith(".")) continue;
              let hit = false;
              try {
                hit = matchesGlob(name, seg);
              } catch {
                hit = true;
              }
              if (hit) next.push(join(d, name));
              if (next.length > 5000) { truncated = true; break; }
            }
          } finally {
            try { directory.closeSync(); } catch { truncated = true; }
          }
          if (truncated) break;
        }
      }
      if (truncated) return { list: [], truncated: true };
      current = next;
      if (current.length > 5000) {
        truncated = true;
        current = current.slice(0, 5000);
      }
    }
    const existing = current.filter((x) => {
      try {
        lstatSync(x);
        return true;
      } catch {
        return false;
      }
    });
    return { list: existing.slice(0, 500).map((x) => (abs ? x : relative(cwd, x) || ".")), truncated: truncated || existing.length > 500 };
  } finally {
    globSpent += Date.now() - t;
  }
}

function globMayReach(cwd: string, pattern: string, roots: string[]): { into: boolean; around: boolean } {
  const raw = normalizeInput(pattern).replace(/\*\*+/g, "*");
  if (!roots.length) return { into: false, around: false };
  if (globSyntaxTooCostly(raw) || roots.some((root) => root.length > 4096 || root.split("/").some((segment) => segment.length > 255))) return { into: true, around: true };
  const q = simplifyBrackets(raw);
  const abs = normalize(isAbsolute(q) ? q : `${cwd}/${q}`);
  if (globStructureTooCostly(abs)) return { into: true, around: true };
  const pSegs = abs.split("/").filter(Boolean);
  let into = false;
  let around = false;
  const test = (path: string, pat: string[]) => {
    try {
      return matchesGlob(path, `/${pat.join("/")}`);
    } catch {
      return true;
    }
  };
  for (const r of roots) {
    const rSegs = r.split("/").filter(Boolean);
    if (pSegs.length >= rSegs.length && test(`/${rSegs.join("/")}`, pSegs.slice(0, rSegs.length))) into = true;
    if (pSegs.length <= rSegs.length && test(`/${rSegs.slice(0, pSegs.length).join("/")}`, pSegs)) around = true;
  }
  return { into, around };
}

function simplifyBrackets(p: string): string {
  let out = "";
  for (let i = 0; i < p.length; i++) {
    if (p[i] !== "[") {
      out += p[i];
      continue;
    }
    let j = i + 1;
    if (p[j] === "!" || p[j] === "^") j++;
    if (p[j] === "]") j++;
    let special = false;
    while (j < p.length && p[j] !== "]") {
      if (p[j] === "[" && /[=.:]/.test(p[j + 1] ?? "")) {
        special = true;
        const close = p.indexOf(`${p[j + 1]}]`, j + 2);
        j = close === -1 ? p.length : close + 2;
      } else j++;
    }
    if (special && j < p.length) {
      out += "?";
      i = j;
    } else out += p[i];
  }
  return out;
}

function globStructureTooCostly(p: string): boolean {
  return (p.match(/\[/g)?.length ?? 0) > 16 || /[?*+@!]\(|[{}]/.test(p) || p.split("/").some((segment) => segment.length > 255 || (segment.match(/\*+/g)?.length ?? 0) > 2);
}

function globSyntaxTooCostly(p: string): boolean {
  return p.length > 256 || globStructureTooCostly(p);
}

function globTooCostly(p: string, maxWildSegments: number): boolean {
  const wild = p.split("/").filter((s) => /[*?[]/.test(s)).length;
  return globSyntaxTooCostly(p) || wild > maxWildSegments || globSpent > GLOB_TIME_BUDGET;
}

function memo<T>(key: string, fn: () => T): T {
  if (memoCache.has(key)) return memoCache.get(key) as T;
  const v = fn();
  if (memoCache.size > 1000) memoCache.clear();
  memoCache.set(key, v);
  return v;
}

const UNKNOWN_PATH = "/__guard_unexpanded__";

function realPath(p: string): string {
  const cached = realCache.get(p);
  if (cached !== undefined) return cached;
  let parts = p.split("/").filter(Boolean);
  let cur = "/";
  let hops = 0;
  let missing = false;
  while (parts.length) {
    const seg = parts.shift()!;
    if (seg === ".") continue;
    if (seg === "..") {
      cur = dirname(cur);
      continue;
    }
    const next = join(cur, seg);
    if (!missing) {
      try {
        const st = lstatSync(next);
        if (st.isSymbolicLink() && hops++ < 40) {
          const target = readlinkSync(next);
          parts = [...target.split("/").filter(Boolean), ...parts];
          if (isAbsolute(target)) cur = "/";
          continue;
        }
      } catch {
        missing = true;
      }
    }
    cur = next;
  }
  if (realCache.size > 10_000) realCache.clear();
  realCache.set(p, cur);
  return cur;
}

function pathVariants(cwd: string, p: string): string[] {
  const q = normalizeInput(p);
  const lexical = resolvePath(cwd, p);
  const physical = realPath(isAbsolute(q) ? q : `${cwd}/${q}`);
  const out = physical === lexical ? [lexical] : [lexical, physical];
  if (/^\/proc\/[^/]+\/(root|cwd|fd)(\/|$)/.test(q)) out.push(q);
  return out;
}

function readFallbackVariants(cwd: string, p: string): string[] {
  const original = resolvePath(cwd, p);
  if (existsSync(original)) return [];
  const nfd = original.normalize("NFD");
  const candidates = [
    original.replace(/ (AM|PM)\./gi, "\u202F$1."),
    nfd,
    original.replace(/'/g, "\u2019"),
    nfd.replace(/'/g, "\u2019"),
  ];
  for (const candidate of candidates) {
    if (candidate !== original && existsSync(candidate)) return [candidate, realPath(candidate)];
  }
  return [];
}

function containsPath(child: string, parent: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

function isInside(child: string, parent: string): boolean {
  return containsPath(child.toLowerCase(), parent.toLowerCase());
}

function isInsideExact(child: string, parent: string): boolean {
  return containsPath(child, parent);
}

function isHardLinked(p: string): boolean {
  try {
    const st = statSync(p);
    return st.isFile() && st.nlink > 1;
  } catch {
    return false;
  }
}

function sensitiveOne(abs: string): string | undefined {
  if (abs.startsWith("/__guard_unparseable_file_url__/")) return "unparseable file:// URL";
  if (abs === UNKNOWN_PATH) return undefined;
  const home = isInside(abs, HOME) ? HOME : realPath(HOME);
  const rel = isInside(abs, home) ? relative(home.toLowerCase(), abs.toLowerCase()) : undefined;
  const first = rel?.split(sep)[0];
  if (rel !== undefined && first) {
    if ([".ssh", ".aws", ".gnupg", ".gpg", ".kube", ".docker", ".azure", ".password-store", ".terraform.d", ".m2", ".gradle"].includes(first)) return `~/${first}`;
    const two = rel.split(sep).slice(0, 2).join("/");
    if ([".config/gh", ".config/gcloud", ".config/op", ".config/hub", ".config/rclone", ".config/sops", ".config/github-copilot", ".cargo/credentials", ".cargo/credentials.toml", ".claude/.credentials.json", ".codex/auth.json", ".gem/credentials"].includes(two))
      return `~/${two}`;
    if ([".netrc", ".npmrc", ".pypirc", ".git-credentials", ".bash_history", ".zsh_history", ".python_history", ".psql_history", ".vault-token", ".pgpass", ".my.cnf", ".terraformrc", ".yarnrc.yml", ".claude.json", ".s3cfg"].includes(rel)) return `~/${rel}`;
    if (rel.startsWith(join(".cache", "huggingface")) || rel.startsWith(join(".local", "share", "fish"))) return `~/${two}`;
  }
  if (/^\/proc\/.*\/environ$/.test(abs)) return "process environment";
  if (/^\/proc\/[^/]+\/(root|cwd)(\/|$)/.test(abs)) return "another view of the file system through /proc";
  const b = basename(abs);
  if (/^\.env(\..+)?$/i.test(b) && !/\.(example|sample|template)$/i.test(b)) return `.env file (${b})`;
  if (/\.(pem|key|p12|pfx|keystore|jks)$/i.test(b)) return `key file (${b})`;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/i.test(b)) return `SSH key (${b})`;
  if (b.toLowerCase() === "auth.json" && isInside(abs, AGENT_DIR)) return "pi credentials";
  return undefined;
}

function sensitiveReason(abs: string): string | undefined {
  return sensitiveOne(abs) ?? sensitiveOne(realPath(abs));
}

function artifactProjectRoot(cwd: string): string {
  const start = resolve(cwd);
  let piRoot: string | undefined;
  for (let dir = start; dir !== HOME && dirname(dir) !== dir; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
    if (!piRoot) {
      try { if (statSync(join(dir, ".pi")).isDirectory()) piRoot = dir; } catch {   }
    }
  }
  return piRoot ?? start;
}

function protectedRoots(cwd: string, sessionDir?: string): string[] {
  const roots = [AGENT_DIR, join(cwd, ".pi"), join(artifactProjectRoot(cwd), ".pi")];
  for (let d = cwd; ; d = dirname(d)) {
    roots.push(join(d, ".agents"));
    if (dirname(d) === d) break;
  }
  if (sessionDir) roots.push(sessionDir);
  return roots.map((r) => normalize(r));
}

function protectedReason(abs: string, roots: string[]): string | undefined {
  const real = realPath(abs);
  const hit = roots.find((r) => isInside(abs, r) || isInside(real, r) || isInside(real, realPath(r)));
  return hit ? `protected path (${hit})` : undefined;
}

function pathLikeTokens(cwd: string, tokens: string[], globs: string[] = []): string[] {
  const out: string[] = [];
  for (const t of tokens) {
    if (!t || t.length > 4096) continue;
    let v: string;
    if (t.startsWith("--")) v = t.includes("=") ? t.slice(t.indexOf("=") + 1) : "";
    else if (t.startsWith("-")) {
      const m = /[/~.$]/.exec(t.slice(1));
      v = m ? t.slice(1 + m.index) : "";
    } else v = t.includes("=") ? t.slice(t.indexOf("=") + 1) : t;
    if (!v) continue;
    if (/^(~|\/|\.|\$HOME|file:)/i.test(v) || v.includes("/") || /\.(env|pem|key|p12|pfx)$/i.test(v) || /^id_[a-z0-9]+/.test(v) || existsSync(resolve(cwd, v)))
      out.push(...pathVariants(cwd, v));
  }
  for (const g of globs) out.push(...expandGlob(cwd, g));
  return out;
}

function globBase(cwd: string, pattern: string): string {
  const p = normalizeInput(pattern);
  const segs = p.split("/");
  const firstGlob = segs.findIndex((s) => /[*?[]/.test(s));
  return resolvePath(cwd, segs.slice(0, Math.max(firstGlob, 0)).join("/") || (isAbsolute(p) ? "/" : "."));
}

function expandGlob(cwd: string, pattern: string): string[] {
  const p = normalizeInput(pattern).replace(/\*\*+/g, "*");
  const segs = p.split("/");
  const out = [globBase(cwd, pattern)];
  const wild = segs.filter((s) => /[*?[]/.test(s));
  if (globTooCostly(p, 3) || globBudget-- <= 0) return [...out, UNKNOWN_PATH];
  if (wild.some((s) => s.startsWith("."))) out.push(UNKNOWN_PATH);
  try {
    const g = timedGlob(p, cwd);
    out.push(...g.list.map((m) => resolvePath(cwd, m)));
    if (g.truncated) out.push(UNKNOWN_PATH);
  } catch {
    out.push(UNKNOWN_PATH);
  }
  return out;
}

function expandGlobFully(cwd: string, pattern: string): { matches: string[]; base: string; complete: boolean } {
  const p = normalizeInput(pattern).replace(/\*\*+/g, "*");
  const base = globBase(cwd, pattern);
  if (globTooCostly(p, 6)) return { matches: [], base, complete: false };
  try {
    const g = timedGlob(p, cwd);
    return { matches: g.list.map((m) => resolvePath(cwd, m)), base, complete: !g.truncated };
  } catch {
    return { matches: [], base, complete: false };
  }
}

const SKIP_WALK = new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "target", ".venv", "venv", "__pycache__"]);

function walkBounded(root: string, fn: (path: string, name: string) => void, maxDepth = 6, maxEntries = 5000, skip = SKIP_WALK, descend?: (path: string, name: string) => boolean): boolean {
  let seen = 0;
  let complete = true;
  const visit = (dir: string, depth: number) => {
    if (depth > maxDepth || seen > maxEntries) {
      complete = false;
      return;
    }
    let directory: import("node:fs").Dir;
    try {
      directory = opendirSync(dir);
    } catch {
      complete = false;
      return;
    }
    try {
      for (;;) {
        let entry: import("node:fs").Dirent | null;
        try { entry = directory.readSync(); } catch { complete = false; return; }
        if (!entry) return;
        if (++seen > maxEntries) {
          complete = false;
          return;
        }
        const p = join(dir, entry.name);
        if (entry.isDirectory()) {
          if (!skip.has(entry.name) && (!descend || descend(p, entry.name))) visit(p, depth + 1);
        } else fn(p, entry.name);
      }
    } finally {
      try { directory.closeSync(); } catch { complete = false; }
    }
  };
  visit(root, 0);
  return complete;
}

function recentlyChangedFiles(root: string, limit = 20): string[] {
  return memo(`recent:${root}`, () => {
    const out: { p: string; m: number }[] = [];
    const since = Date.now() - 24 * 3600_000;
    walkBounded(root, (p) => {
      try {
        const st = statSync(p);
        if (st.mtimeMs > since && st.size < 200_000) out.push({ p, m: st.mtimeMs });
      } catch {   }
    });
    return out.sort((a, b) => b.m - a.m).slice(0, limit).map((x) => x.p);
  });
}

const BUILTIN_TOOLS = new Set(["bash", "edit", "write", "read", "grep", "find", "ls"]);

const EXECUTION_ENV = /^(path|bash_env|env|bashopts|shellopts|ps4|cdpath|oldpwd|ripgrep_config_path|grep_options|ld_.*|dyld_.*|bash_func_.*)$/i;

function executionContext(tool: string, cwd: string, targets: string[], parsed?: ShellAnalysis): ExecutionContext {
  const builtInPrograms = tool === "grep" ? ["rg"] : tool === "find" ? ["fd", "fdfind"] : [];
  const commands = parsed
    ? commandsWithBases(parsed, cwd).map(({ s, bases }) => ({ programs: commandPrograms(s.argv), bases, assigns: s.assigns }))
    : builtInPrograms.length ? [{ programs: builtInPrograms, bases: [cwd], assigns: [] }] : [];
  const environment = commands.length ? Object.entries(process.env).filter(([key]) => EXECUTION_ENV.test(key)) : [];
  const path = environment.find(([key]) => key.toLowerCase() === "path")?.[1];
  const executables = commands.flatMap(({ programs, bases, assigns }) => {
    const commandPath = assigns.find(value => value.startsWith("PATH="))?.slice(5);
    const directories = [join(AGENT_DIR, "bin"), ...(commandPath ?? path ?? "").split(delimiter)];
    return bases.flatMap(base => programs.flatMap(program => /[/\\]/.test(program)
      ? [resolvePath(base, program)]
      : directories.map(dir => resolvePath(base, join(dir, program)))));
  });
  const files = [...new Set([...targets, ...executables])].map((file): ExecutionFile => {
    const real = realPath(file);
    try {
      const { dev, ino, mode, size, mtimeMs, ctimeMs, nlink } = statSync(real);
      return [file, real, dev, ino, mode, size, mtimeMs, ctimeMs, nlink];
    } catch {
      return [file, real];
    }
  });
  return { environment, files };
}

const INCOMPLETE_DIRECTORY_COMPARISON = "/__guard_incomplete_directory_comparison__";

const hasGlob = (t: string): boolean => /[*?[]/.test(t);

function bashWriteTargets(raw: string[]): string[] {
  const a = commandArgv(raw);
  const args = nonFlags(a);
  const out = optionValue(a, ["--output"]);
  switch (a[0]) {
    case "tee": case "truncate": case "touch": case "rm": case "rmdir": case "mkdir": case "chmod": case "chown": case "shred": case "unlink":
      out.push(...args);
      break;
    case "cp": case "mv": case "install": case "ln": case "rsync": case "scp":
      if (args.length) out.push(args[args.length - 1]);
      out.push(...optionValue(a, ["-t", "--target-directory"]));
      break;
    case "sed": case "perl":
      if (a.some((t) => /^-[A-Za-z]*i/.test(t) || t.startsWith("--in-place"))) out.push(...args);
      break;
    case "dd":
      out.push(...a.filter((t) => t.startsWith("of=")).map((t) => t.slice(3)));
      break;
    case "sort": case "tree": case "curl":
      out.push(...optionValue(a, ["-o"]));
      break;
    case "wget":
      out.push(...optionValue(a, ["-O", "-o", "--output-document"]));
      break;
    case "find":
      out.push(...optionValue(a, ["-fprint", "-fprint0", "-fprintf", "-fls"]));
      break;
    case "uniq":
      if (args.length > 1) out.push(args[1]);
      break;
    case "tar":
      out.push(...optionValue(a, ["-C", "--directory", "-f", "--file"]));
      break;
  }
  return out;
}

function allStrings(v: unknown, out: string[] = []): string[] {
  if (typeof v === "string") out.push(v);
  else if (Array.isArray(v)) v.forEach((x) => allStrings(x, out));
  else if (v && typeof v === "object") for (const [key, value] of Object.entries(v)) { out.push(key); allStrings(value, out); }
  return out;
}

function hasUninspectedToolInput(tool: string, input: unknown): boolean {
  return !BUILTIN_TOOLS.has(tool) && allStrings(input).some((value) => value.length >= 16 * 1024);
}

function piString(value: unknown): string | undefined {
  if (value === null || typeof value === "string" || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value))) return String(value);
  return undefined;
}

function inputPaths(tool: string, input: ToolCallData["input"], cwd: string, parsed?: ShellAnalysis): InputPaths {
  return memo(`inputPaths:${tool}:${cwd}:${JSON.stringify(input)}`, () => computeInputPaths(tool, input, cwd, parsed));
}

function computeInputPaths(tool: string, input: ToolCallData["input"], cwd: string, parsed?: ShellAnalysis): InputPaths {
  if (tool === "bash" && parsed) {
    const reads: string[] = [];
    const writes: string[] = [];
    const commands = commandsWithBases(parsed, cwd);
    for (const { s, a, bases, dirs } of commands) {
      const moves = ["cd", "pushd", "popd", "basename", "dirname", "echo", "printf"].includes(a[0]);
      const search = isSearchCommand(s);
      const commandReads = new Set(s.reads);
      const commandWrites = new Set([...s.writes, ...(search ? [] : bashWriteTargets(s.argv))]);
      // Search arguments can be patterns. Expand the globs that psh reports as paths.
      const globs = search ? s.globs.filter(path => commandReads.has(path)) : s.globs;
      const endOfOptions = s.argv.indexOf("--");
      const operands = endOfOptions < 0 ? [] : s.argv.slice(endOfOptions + 1).map(t => t.startsWith("-") ? "./" + t : t);
      for (const base of bases) {
        if (!search && !moves) {
          reads.push(...pathLikeTokens(base, [...a.slice(1), ...s.argv.slice(1), ...operands]));
        }
        reads.push(...[...commandReads].flatMap(path => pathVariants(base, path)), ...pathLikeTokens(base, [], globs));
        writes.push(...[...commandWrites].flatMap(path => [...pathVariants(base, path), ...(hasGlob(path) ? globTargets(base, path) : [])]));
      }
      if (!moves) for (const d of dirs) if (d !== cwd) reads.push(d);
      if (a[0] === "diff") for (const base of bases) reads.push(...dirChildren(pathLikeTokens(base, nonFlags(a))));
    }
    if (parsed.redirects.reads.length || parsed.redirects.writes.length) {
      const bases = new Set([cwd, ...commands.flatMap(({ bases }) => bases)]);
      for (const base of bases) {
        reads.push(...parsed.redirects.reads.flatMap((path) => [...pathVariants(base, path), ...(hasGlob(path) ? expandGlob(base, path) : [])]));
        writes.push(...parsed.redirects.writes.flatMap((path) => [...pathVariants(base, path), ...(hasGlob(path) ? globTargets(base, path) : [])]));
      }
    }
    return { reads, writes };
  }
  if (!BUILTIN_TOOLS.has(tool)) {
    const strs = allStrings(input).filter((x) => x.length < 16 * 1024);
    const words = strs.flatMap((x) => (/\s/.test(x.trim()) ? [x, ...analyzeShell(x).commands.flatMap(({ argv }) => argv)] : [x]));
    const literals = strs.filter((x) => !/[\r\n]/.test(x) && !/^https?:\/\//i.test(x) && (/^(?:\/|~\/|\.{1,2}\/|\$HOME\/|file:\/\/)/i.test(x) || x.includes("/")));
    const ps = [...pathLikeTokens(cwd, words), ...literals.flatMap((x) => pathVariants(cwd, x))];
    return { reads: ps, writes: ps };
  }
  const p: string[] = [];
  for (const k of ["path", "file_path", "filePath", "file", "dir", "directory"]) {
    const argument = input?.[k];
    const value = k === "path" && (tool === "write" || tool === "edit") ? piString(argument) : typeof argument === "string" ? argument : undefined;
    if (value === undefined) continue;
    p.push(...pathVariants(cwd, value));
    if (tool === "read") p.push(...readFallbackVariants(cwd, value));
  }
  if (tool === "edit" || tool === "write") return { reads: [], writes: p };
  return { reads: p, writes: [] };
}

function dirChildren(paths: string[]): string[] {
  const out: string[] = [];
  for (const p of paths) {
    let directory: import("node:fs").Dir;
    try {
      if (!statSync(p).isDirectory()) continue;
      directory = opendirSync(p);
    } catch (error: any) {
      if (error?.code === "ENOENT" || error?.code === "ENOTDIR") continue;
      return [INCOMPLETE_DIRECTORY_COMPARISON];
    }
    try {
      for (;;) {
        const entry = directory.readSync();
        if (!entry) break;
        if (out.length >= 2000) return [INCOMPLETE_DIRECTORY_COMPARISON];
        out.push(join(p, entry.name));
      }
    } catch {
      return [INCOMPLETE_DIRECTORY_COMPARISON];
    } finally {
      try { directory.closeSync(); } catch { return [INCOMPLETE_DIRECTORY_COMPARISON]; }
    }
  }
  return out;
}

function globTargets(base: string, t: string): string[] {
  const e = expandGlobFully(base, t);
  return e.complete ? e.matches : [e.base];
}

function safeUser(): string {
  try {
    return userInfo().username;
  } catch {
    return "";
  }
}

function cdTargets(dirs: string[], target: string | undefined, assigns: string[], roots: string[]): string[] {
  const home = assigns.find((x) => x.startsWith("HOME="))?.slice(5);
  if (!target || target === "-") return [home ? resolvePath(dirs[0], home) : homedir()];
  const tilde = /^~([^/]+)(.*)$/.exec(target);
  if (tilde) {
    if (tilde[1] !== safeUser()) return dirs;
    target = `~${tilde[2]}`;
  }
  const cdpath = assigns.find((x) => x.startsWith("CDPATH="))?.slice(7) ?? process.env.CDPATH;
  const out: string[] = [];
  for (const d of dirs) {
    if (hasGlob(target)) {
      out.push(...expandGlobFully(d, target).matches);
      for (const r of roots) for (let x = r; x !== dirname(x); x = dirname(x)) if (globMayReach(d, target, [x]).into && globMayReach(d, target, [x]).around) out.push(x);
    } else out.push(resolvePath(d, target));
    if (cdpath && !/^(\/|\.\.?(\/|$)|~)/.test(target))
      for (const e of cdpath.split(":").filter(Boolean)) out.push(resolvePath(e, target));
  }
  return [...new Set(out)].slice(0, 16);
}

function commandsWithBases(parsed: ShellAnalysis, cwd: string): ShellCommandPaths[] {
  return memo(`subs:${cwd}:${JSON.stringify(parsed.commands)}`, () => computeCommandsWithBases(parsed, cwd));
}

function computeCommandsWithBases(parsed: ShellAnalysis, cwd: string): ShellCommandPaths[] {
  const out: ShellCommandPaths[] = [];
  const roots = protectedRoots(cwd);
  const union = (...xs: string[][]): string[] => [...new Set(xs.flat())].slice(0, 16);
  const locationDirs = (raw: string[], from: string[]): string[] =>
    LOCATION_VALUE_OPTIONS.flatMap((o) => optionValue(raw, [o])).flatMap((v) => from.map((d) => resolvePath(d, v)));
  const scopes = new Map<number | null, { dirs: string[]; previous: string[]; stack: string[][]; visited: Set<string> }>();
  for (const s of parsed.commands) {
    let scope = scopes.get(s.parent);
    if (!scope) {
      const dirs = s.parent === null ? [cwd] : out[s.parent].bases;
      scope = { dirs, previous: dirs, stack: [], visited: new Set(dirs) };
      scopes.set(s.parent, scope);
    }
    let { dirs } = scope;
    const { stack, visited } = scope;
    const a = commandArgv(s.argv);
    out.push({
      s,
      a,
      bases: union(dirs, [cwd], locationDirs(s.argv, [...new Set([...dirs, cwd])])),
      dirs,
    });
    const arg = a[1] === "-" ? "-" : nonFlags(a)[0];

    if (a[0] === "cd") {
      const oldpwd = s.assigns.find((x) => x.startsWith("OLDPWD="))?.slice(7);
      dirs = arg === "-" && !oldpwd ? scope.previous : cdTargets(dirs, arg === "-" ? oldpwd : arg, s.assigns, roots);
    } else if (a[0] === "pushd" && s.argv.includes("-n")) {
      if (arg) stack.push(cdTargets(dirs, arg, s.assigns, roots));
    } else if (a[0] === "pushd") {
      if (arg && /^[+-]\d+$/.test(arg)) dirs = union([...visited]);
      else if (!arg) {
        const top = stack.pop();
        stack.push(dirs);
        dirs = top ?? dirs;
      } else {
        stack.push(dirs);
        dirs = cdTargets(dirs, arg, s.assigns, roots);
      }
    } else if (a[0] === "popd") {
      dirs = arg && /^[+-]\d+$/.test(arg) ? union([...visited]) : union(stack.pop() ?? [...visited], dirs);
    }
    if (dirs !== scope.dirs) scope.previous = scope.dirs;
    scope.dirs = dirs;
    for (const d of dirs) visited.add(d);
  }
  return out;
}

const LOCATION_VALUE_OPTIONS = ["-C", "--git-dir", "--work-tree", "--prefix", "--dir", "--cwd", "--directory", "--manifest-path"];
