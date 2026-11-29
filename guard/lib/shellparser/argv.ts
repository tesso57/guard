import { basename } from "node:path";

const WRAPPERS: Record<string, string[]> = {
  eval: [],
  setsid: [],
  unbuffer: [],
  ionice: ["-c", "-n", "-p", "-t"],
  chrt: [],
  taskset: [],
  flock: ["-w", "--timeout", "-E", "--conflict-exit-code"],
  strace: ["-o", "-e", "-p", "-s", "-u", "-E", "-P", "-I", "-b"],
  ltrace: ["-o", "-e", "-p", "-s", "-u", "-n"],
  busybox: [],
  timeout: ["-s", "--signal", "-k", "--kill-after"],
  env: ["-u", "--unset", "-C", "--chdir", "-S", "--split-string"],
  sudo: ["-u", "-g", "-h", "-p", "-U", "-C", "-D", "-r", "-t"],
  doas: ["-u", "-C"],
  nohup: [],
  command: [],
  builtin: [],
  exec: ["-a"],
  nice: ["-n", "--adjustment"],
  time: ["-f", "--format", "-o", "--output"],
  stdbuf: ["-i", "-o", "-e"],
  xargs: ["-I", "-i", "-n", "-P", "-L", "-l", "-s", "-d", "-E", "-a", "--arg-file", "--delimiter", "--max-args", "--max-procs"],
};

function unwrapCommandWrappers(a: string[]): string[] {
  let start = 0;
  for (;;) {
    const name = basename(a[start] ?? "");
    const w = Object.hasOwn(WRAPPERS, name) ? WRAPPERS[name] : undefined;
    if (!w) {
      return a.slice(start);
    }
    let next = start + 1;
    while (next < a.length && (a[next].startsWith("-") || (name === "env" && /^[^=]+=/.test(a[next])))) {
      const option = a[next++];
      if (w.includes(option) && next < a.length) next++;
    }
    if (["timeout", "chrt", "taskset", "flock"].includes(name) && next < a.length) next++;
    start = next;
  }
}

export function commandPrograms(argv: string[]): string[] {
  return [...new Set([argv[0], unwrapCommandWrappers(argv)[0]].filter(Boolean))];
}

export function commandArgv(raw: string[]): string[] {
  const argv = unwrapCommandWrappers(raw);
  if (!argv.length) return [];
  return [basename(argv[0]), ...argv.slice(1)];
}

export const nonFlags = (a: string[]): string[] => {
  const rest = a.slice(1);
  const dd = rest.indexOf("--");
  return dd < 0 ? rest.filter((t) => !t.startsWith("-")) : [...rest.slice(0, dd).filter((t) => !t.startsWith("-")), ...rest.slice(dd + 1)];
};

const isLongOption = (t: string, name: string): boolean => {
  const n = t.split("=")[0];
  return n.startsWith("--") && n.length >= 3 && name.startsWith(n);
};

export const optionValue = (a: string[], names: string[]): string[] => {
  const out: string[] = [];
  a.forEach((t, i) => {
    for (const n of names) {
      if (t === n && a[i + 1]) out.push(a[i + 1]);
      else if (n.length === 2 && n.startsWith("-") && t.startsWith(n) && t.length > 2 && !t.startsWith("--")) out.push(t.slice(2));
      else if (n.startsWith("--") && isLongOption(t, n)) {
        const eq = t.indexOf("=");
        if (eq > 0) out.push(t.slice(eq + 1));
        else if (a[i + 1]) out.push(a[i + 1]);
      }
    }
  });
  return out;
};
