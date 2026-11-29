import { z } from "zod";

type ShellPaths = { reads: string[]; writes: string[] };

type ShellCommand = ShellPaths & {
  name: string | null;
  parent: number | null;
  argv: string[];
  assigns: string[];
  globs: string[];
};

export type ShellAnalysis = {
  ok: boolean;
  commands: ShellCommand[];
  redirects: ShellPaths;
  dynamic: boolean;
};

const PshIndex = z.int().nonnegative().nullable();
const PshWord = z.object({ text: z.string(), value: z.string().nullable() });
const PshEffect = z.object({
  path: z.string().nullable(),
  command: PshIndex,
  source: PshIndex,
  span: z.tuple([z.int().nonnegative(), z.int().nonnegative()]),
});
const PshClassification = z.object({
  ok: z.boolean(),
  categories: z.array(z.string()),
  commands: z.array(z.object({
    name: z.string().nullable(),
    parent: PshIndex,
    words: z.array(PshWord),
    assigns: z.array(PshWord),
    redirects: z.array(z.object({ target: PshWord.nullable() })),
  })),
  sources: z.array(z.object({ text: z.string() })),
  reads: z.array(PshEffect),
  writes: z.array(PshEffect),
});

function stripOuterQuotes(text: string): string {
  return text.replace(/^(["'])([\s\S]*)\1$/, "$2");
}

export function decodeShellAnalysis(json: unknown, command: Buffer): ShellAnalysis {
  const classification = PshClassification.parse(json);
  const sources = classification.sources.map(({ text }) => Buffer.from(text));
  const redirects: ShellPaths = { reads: [], writes: [] };
  let dynamic = classification.categories.includes("unknown");
  const commands = classification.commands.map(({ name, parent, words, assigns, redirects }): ShellCommand => {
    const targets = redirects.flatMap(({ target }) => target === null ? [] : [target]);
    const args = [...words, ...targets];
    dynamic ||= assigns.length > 0 || args.some(({ value }) => value === null);
    return {
      name,
      parent,
      argv: words.map(({ text, value }) => value ?? stripOuterQuotes(text)),
      assigns: assigns.map(({ text }) => {
        const equals = text.indexOf("=") + 1;
        return text.slice(0, equals) + stripOuterQuotes(text.slice(equals));
      }),
      // psh decodes quoted literals and glob words to the same value.
      globs: args.flatMap(({ text, value }) => {
        const unquoted = text.replace(/\\[\s\S]|'[^']*'|"(?:\\[\s\S]|[^"\\])*"/g, "");
        return /[*?]|\[[^\]]*\]/.test(unquoted) ? [value ?? stripOuterQuotes(text)] : [];
      }),
      reads: [],
      writes: [],
    };
  });

  for (const kind of ["reads", "writes"] as const) {
    for (const effect of classification[kind]) {
      const target = effect.command === null ? redirects : commands[effect.command];
      const source = effect.source === null ? command : sources[effect.source];
      const path = effect.path ?? stripOuterQuotes(source.subarray(...effect.span).toString());
      dynamic ||= effect.path === null;
      if (path) target[kind].push(path);
    }
  }

  return { ok: classification.ok, commands, redirects, dynamic };
}
