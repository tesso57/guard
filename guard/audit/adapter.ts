import { appendFileSync, closeSync, constants, fstatSync, lstatSync, mkdirSync, openSync, readSync, renameSync, rmdirSync } from "node:fs";
import { join } from "node:path";
import { DATA_DIR } from "../lib/pi/paths.ts";
import { redact } from "../lib/text/redact.ts";
import type { AuditRecord } from "./audit.ts";
import { AuditFileRecord, decode, encode } from "./model.ts";

const FILE = join(DATA_DIR, "audit.jsonl");
const LOCK = FILE + ".lock";
const MAX_BYTES = 5 * 1024 * 1024;

function lockAuditFile(): void {
  const deadline = performance.now() + 500;
  for (;;) {
    try {
      mkdirSync(LOCK, { mode: 0o700 });
      return;
    } catch (e: any) {
      if (e?.code !== "EEXIST" || performance.now() >= deadline) throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  }
}

function appendLocked(line: string): boolean {
  try {
    const st = lstatSync(FILE);
    if (st.isFile() && st.nlink === 1 && st.size > MAX_BYTES) renameSync(FILE, FILE + ".1");
  } catch (e: any) {
    if (e?.code !== "ENOENT") throw e;
  }

  const fd = openSync(FILE, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NONBLOCK | constants.O_NOFOLLOW, 0o600);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1) return false;
    appendFileSync(fd, line);
    return true;
  } finally {
    closeSync(fd);
  }
}

export function append(rec: AuditRecord): boolean {
  try {
    const line = JSON.stringify(redact(encode(rec))) + "\n";
    mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
    lockAuditFile();
    try {
      return appendLocked(line);
    } finally {
      rmdirSync(LOCK);
    }
  } catch {
    return false;
  }
}

function readAuditTail(fd: number, limit: number): AuditRecord[] {
  const st = fstatSync(fd);
  if (!st.isFile() || st.nlink !== 1) return [];
  const size = st.size;
  const len = Math.min(size, 256 * 1024);
  const prefix = size > len ? 1 : 0;
  const buf = Buffer.alloc(len + prefix);
  let read = 0;
  while (read < buf.length) {
    const count = readSync(fd, buf, read, buf.length - read, size - len - prefix + read);
    if (count === 0) break;
    read += count;
  }
  const records: AuditRecord[] = [];
  let start = 0;
  for (let i = 0; i <= read; i++) {
    if (i !== read && buf[i] !== 10) continue;

    if (!prefix || start !== 0) {
      try {
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(buf.subarray(start, i));
        records.push(decode(AuditFileRecord.parse(JSON.parse(text))));
      } catch {
        // Skip malformed lines.
      }
    }
    start = i + 1;
  }
  return records.slice(-limit);
}

/** Returns the newest records in chronological order. */
export function head(n: number): AuditRecord[] {
  if (!Number.isSafeInteger(n) || n <= 0) return [];
  try {
    const fd = openSync(FILE, constants.O_RDONLY | constants.O_NONBLOCK | constants.O_NOFOLLOW);
    try {
      return readAuditTail(fd, Math.min(n, 1000));
    } finally {
      try { closeSync(fd); } catch {   }
    }
  } catch {
    return [];
  }
}
