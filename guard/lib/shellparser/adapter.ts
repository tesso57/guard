import { readFileSync } from "node:fs";
import { decodeShellAnalysis, type ShellAnalysis } from "./model.ts";

type PshParser = WebAssembly.Exports & {
  memory: WebAssembly.Memory;
  psh_abi_version: () => number;
  psh_in: (length: number) => number;
  psh_classify: (length: number, flags: number) => number;
  psh_out_ptr: () => number;
  psh_out_len: () => number;
};

let pshParser: PshParser | undefined;

function loadShellParser(): PshParser {
  const binary = readFileSync(new URL("./psh-parser.wasm", import.meta.url));
  const module = new WebAssembly.Module(binary);
  const instance = new WebAssembly.Instance(module, {
    psh: { host_call() { throw new Error("The psh analyzer requested a host operation"); } },
  });
  const parser = instance.exports as PshParser;
  if (parser.psh_abi_version() !== 3) {
    throw new Error("Unsupported psh analyzer ABI");
  }
  return parser;
}

export function analyzeShell(command: string): ShellAnalysis {
  if (Buffer.byteLength(command) > 16 * 1024) {
    return { ok: false, commands: [], redirects: { reads: [], writes: [] }, dynamic: true };
  }

  const input = Buffer.from(command);
  const parser = pshParser ??= loadShellParser();
  const pointer = parser.psh_in(input.byteLength);
  new Uint8Array(parser.memory.buffer, pointer, input.byteLength).set(input);
  parser.psh_classify(input.byteLength, 2); // Compact JSON.
  const json = Buffer.from(parser.memory.buffer, parser.psh_out_ptr(), parser.psh_out_len()).toString();
  return decodeShellAnalysis(JSON.parse(json), input);
}
