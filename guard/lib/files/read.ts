import { closeSync, constants, fstatSync, openSync, readSync, realpathSync, statSync, type Stats } from "node:fs";

export const MAX_FILE_BYTES = 1_000_000;

export function readRegularText(path: string, maxBytes = MAX_FILE_BYTES, verify?: (stat: Stats) => boolean): string {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NONBLOCK | (verify ? constants.O_NOFOLLOW : 0));
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw new Error(`not a regular file: ${path}`);
    if (verify && !verify(st)) throw new Error(`file changed: ${path}`);
    if (st.size >= maxBytes) throw new Error(`file too large: ${path}`);
    const chunks: Buffer[] = [];
    let used = 0;
    while (used < maxBytes) {
      const buf = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes - used));
      const count = readSync(fd, buf, 0, buf.length, null);
      if (count === 0) {
        if (verify && !verify(fstatSync(fd))) throw new Error(`file changed: ${path}`);
        try {
          return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Buffer.concat(chunks, used));
        } catch {
          throw new Error(`invalid UTF-8: ${path}`);
        }
      }
      chunks.push(buf.subarray(0, count));
      used += count;
    }
    throw new Error(`file grew too large: ${path}`);
  } finally {
    closeSync(fd);
  }
}

function sameFile(a: Stats, b: Stats) {
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs && a.nlink === b.nlink;
}

export function readBoundedText(path: string, canRead: (target: string) => boolean): string | undefined {
  try {
    const target = realpathSync(path);
    if (!canRead(target)) return undefined;
    const expected = statSync(target);
    return readRegularText(target, MAX_FILE_BYTES, stat =>
      stat.nlink === 1 && sameFile(stat, expected) && realpathSync(path) === target && sameFile(stat, statSync(target)));
  } catch {
    return undefined;
  }
}
