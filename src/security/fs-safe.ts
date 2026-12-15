/**
 * Filesystem primitives that defend against path traversal, symlink attacks and
 * unexpected file replacement. Every DevHarness write goes through this module.
 */
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep, basename } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { isSameProcess, processStartToken } from '../process/pid.js';
import { DevHarnessError, ExitCode, securityBlocked, usageError } from '../util/errors.js';

export const DIR_MODE = 0o700;
export const FILE_MODE = 0o600;

/** True when `child` is `parent` or lives below it (both must be absolute, normalised). */
export function isInside(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel) && rel !== '..');
}

/** Reject relative path segments that try to climb out of a base directory. */
export function assertSafeRelative(rel: string): void {
  if (rel.includes('\0')) throw securityBlocked('Path contains a NUL byte.');
  if (isAbsolute(rel)) throw securityBlocked(`Absolute path not allowed here: ${rel}`);
  const parts = rel.split(/[\\/]+/);
  if (parts.some((p) => p === '..')) throw securityBlocked(`Path traversal rejected: ${rel}`);
}

/**
 * Join `rel` onto `base` and guarantee the result stays inside `base`,
 * both lexically and after resolving any symlinks that already exist.
 */
export function safeJoin(base: string, rel: string): string {
  assertSafeRelative(rel);
  const target = resolve(base, rel);
  if (!isInside(resolve(base), target)) throw securityBlocked(`Path escapes ${base}: ${rel}`);
  assertNoSymlinkEscape(base, target);
  return target;
}

/**
 * Walk from `base` to `target` and refuse if any existing component is a symlink.
 * Used for DevHarness-owned trees and project context directories.
 */
export function assertNoSymlinkEscape(base: string, target: string): void {
  const rb = resolve(base);
  const rel = relative(rb, resolve(target));
  if (rel.startsWith('..') || isAbsolute(rel)) throw securityBlocked(`Path escapes ${base}`);
  let cur = rb;
  for (const part of rel.split(sep).filter(Boolean)) {
    cur = join(cur, part);
    let st;
    try {
      st = lstatSync(cur);
    } catch {
      return; // remaining components do not exist yet
    }
    if (st.isSymbolicLink()) {
      throw securityBlocked(
        `Refusing to follow symlink at ${cur}.`,
        'DevHarness never follows symlinks inside protected or context directories.',
      );
    }
  }
}

/** Canonicalise an existing directory path (realpath) and verify it is a directory. */
export function canonicalDir(p: string): string {
  if (p.includes('\0')) throw usageError('Path contains a NUL byte.');
  const abs = resolve(expandHome(p));
  if (!existsSync(abs))
    throw new DevHarnessError(`Path does not exist: ${abs}`, ExitCode.NOT_FOUND);
  const real = realpathSync(abs);
  if (!statSync(real).isDirectory()) throw usageError(`Not a directory: ${real}`);
  return real;
}

export function expandHome(p: string): string {
  if (p === '~') return process.env.HOME ?? p;
  if (p.startsWith('~/')) return join(process.env.HOME ?? '~', p.slice(2));
  return p;
}

/** Create a directory (recursively) with owner-only permissions; refuse symlinked dirs. */
export function ensurePrivateDir(dir: string): void {
  if (existsSync(dir)) {
    const st = lstatSync(dir);
    if (st.isSymbolicLink()) throw securityBlocked(`Refusing to use symlinked directory ${dir}`);
    if (!st.isDirectory()) throw securityBlocked(`Expected a directory at ${dir}`);
    if ((st.mode & 0o077) !== 0) chmodSync(dir, DIR_MODE);
    return;
  }
  mkdirSync(dir, { recursive: true, mode: DIR_MODE });
  chmodSync(dir, DIR_MODE);
}

/** Create a directory that is not necessarily private (e.g. inside a user project). */
export function ensureDir(dir: string, mode = 0o755): void {
  if (existsSync(dir)) {
    const st = lstatSync(dir);
    if (st.isSymbolicLink()) throw securityBlocked(`Refusing to use symlinked directory ${dir}`);
    if (!st.isDirectory()) throw securityBlocked(`Expected a directory at ${dir}`);
    return;
  }
  mkdirSync(dir, { recursive: true, mode });
}

export interface WriteOptions {
  mode?: number;
  /** Fail if the file already exists (never overwrite). */
  exclusive?: boolean;
}

/**
 * Atomic write: create a uniquely named temp file with O_EXCL|O_NOFOLLOW in the
 * same directory, fsync, then rename over the target. The target is never
 * opened through a symlink, and a symlink planted at the target path is refused.
 */
export function writeFileAtomic(
  file: string,
  data: string | Buffer,
  opts: WriteOptions = {},
): void {
  const mode = opts.mode ?? FILE_MODE;
  const dir = dirname(file);
  if (existsSync(file)) {
    const st = lstatSync(file);
    if (st.isSymbolicLink()) throw securityBlocked(`Refusing to write through symlink ${file}`);
    if (opts.exclusive)
      throw new DevHarnessError(`File already exists: ${file}`, ExitCode.CONFLICT);
  }
  const tmp = join(dir, `.${basename(file)}.${randomBytes(6).toString('hex')}.tmp`);
  const fd = openSync(
    tmp,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
    mode,
  );
  try {
    const buf = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
    let off = 0;
    while (off < buf.length) off += writeSync(fd, buf, off, buf.length - off);
    // Set the mode on the descriptor before the rename: a chmod by path after
    // the rename would follow a symlink swapped in at the target.
    fchmodSync(fd, mode);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    try {
      unlinkSync(tmp);
    } catch {
      /* ignore */
    }
    throw e;
  }
  closeSync(fd);
  if (opts.exclusive && existsSync(file)) {
    unlinkSync(tmp);
    throw new DevHarnessError(`File already exists: ${file}`, ExitCode.CONFLICT);
  }
  renameSync(tmp, file);
}

/** Append a line to a file opened with O_APPEND|O_NOFOLLOW (audit logs). */
export function appendLine(file: string, line: string, mode = FILE_MODE): void {
  const fd = openSync(
    file,
    constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | (constants.O_NOFOLLOW ?? 0),
    mode,
  );
  try {
    const buf = Buffer.from(line.endsWith('\n') ? line : line + '\n', 'utf8');
    writeSync(fd, buf);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Read a regular file without following a symlink at the final component.
 * Opens with O_NOFOLLOW|O_NONBLOCK and checks the opened descriptor, so a
 * symlink or FIFO swapped in after a check cannot be read through.
 */
export function readFileNoFollow(file: string, maxBytes = 5 * 1024 * 1024): string {
  return readBufferNoFollow(file, maxBytes).toString('utf8');
}

export function readBufferNoFollow(file: string, maxBytes = 5 * 1024 * 1024): Buffer {
  let fd: number;
  try {
    fd = openSync(
      file,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === 'ELOOP' || code === 'EMLINK')
      throw securityBlocked(`Refusing to read through symlink ${file}`);
    throw e;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw securityBlocked(`Not a regular file: ${file}`);
    if (st.size > maxBytes) throw securityBlocked(`File too large (${st.size} bytes): ${file}`);
    const buf = Buffer.alloc(st.size);
    let off = 0;
    while (off < buf.length) {
      const n = readSync(fd, buf, off, buf.length - off, off);
      if (n === 0) break;
      off += n;
    }
    return buf.subarray(0, off);
  } finally {
    closeSync(fd);
  }
}

export interface PermissionFinding {
  path: string;
  problem: string;
}

/** Report DevHarness-owned paths that are group/world accessible or symlinked. */
export function auditPermissions(paths: string[]): PermissionFinding[] {
  const out: PermissionFinding[] = [];
  for (const p of paths) {
    if (!existsSync(p)) continue;
    const st = lstatSync(p);
    if (st.isSymbolicLink()) out.push({ path: p, problem: 'is a symlink' });
    else if ((st.mode & 0o077) !== 0)
      out.push({ path: p, problem: `mode ${(st.mode & 0o777).toString(8)} is not owner-only` });
    if (typeof process.getuid === 'function' && st.uid !== process.getuid())
      out.push({ path: p, problem: 'not owned by the current user' });
  }
  return out;
}

/**
 * Cross-process mutual exclusion for read-modify-write of shared files
 * (config.yaml, context documents).
 *
 * Lock files live in DevHarness's private locks directory, never in a project
 * (a repository could otherwise plant a FIFO, a symlink or a fake owner). The
 * file is created with O_EXCL and records the owner's PID and start time; a
 * lock whose owner is gone (or whose PID was reused) is taken over by renaming
 * it aside first, so two waiters cannot both remove it.
 */
export function withFileLock<T>(locksDir: string, key: string, fn: () => T, timeoutMs = 10_000): T {
  ensurePrivateDir(locksDir);
  const lock = join(
    locksDir,
    `${createHash('sha256').update(key).digest('hex').slice(0, 32)}.lock`,
  );
  const deadline = Date.now() + timeoutMs;
  const me = `${process.pid} ${processStartToken(process.pid) ?? ''}`;
  let fd: number | undefined;
  while (fd === undefined) {
    try {
      fd = openSync(
        lock,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        FILE_MODE,
      );
      writeSync(fd, me);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
      const owner = readLockOwner(lock);
      // An owner line that is empty or unparseable usually means the holder has
      // created the file but not written its PID yet: only treat it as stale
      // once it is clearly old.
      const stale = owner
        ? owner.valid
          ? !isSameProcess(owner.pid, owner.token)
          : Date.now() - owner.mtimeMs > 5_000
        : false;
      if (owner && stale) {
        takeOverStale(lock, owner.raw);
        continue;
      }
      if (Date.now() > deadline)
        throw new DevHarnessError(
          `Timed out waiting for a DevHarness lock (${key}).`,
          ExitCode.CONFLICT,
          `If no other DevHarness command is running, delete ${lock}.`,
        );
      sleepSync(25);
    }
  }
  try {
    return fn();
  } finally {
    closeSync(fd);
    // Release only our own lock: if it was (wrongly) taken over, the file now
    // belongs to another process and must not be removed.
    if (readLockOwner(lock)?.raw === me) {
      try {
        unlinkSync(lock);
      } catch {
        /* ignore */
      }
    }
  }
}

/** Read a lock's owner without following symlinks or blocking on FIFOs. */
function readLockOwner(
  lock: string,
): { pid: number; token: string; raw: string; valid: boolean; mtimeMs: number } | null {
  let fd: number;
  try {
    fd = openSync(
      lock,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
  } catch {
    return null; // vanished, or not something we will read
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 256) return null;
    const buf = Buffer.alloc(256);
    const raw = buf.subarray(0, readSync(fd, buf, 0, 256, 0)).toString('utf8');
    const [pid, ...token] = raw.trim().split(' ');
    const n = Number(pid);
    return {
      pid: n,
      token: token.join(' '),
      raw,
      valid: Number.isInteger(n) && n > 0,
      mtimeMs: st.mtimeMs,
    };
  } finally {
    closeSync(fd);
  }
}

function takeOverStale(lock: string, staleRaw: string): void {
  const aside = `${lock}.stale-${process.pid}-${randomBytes(4).toString('hex')}`;
  try {
    renameSync(lock, aside);
  } catch {
    return; // someone else took it over first
  }
  const moved = readLockOwner(aside);
  if (moved && moved.raw !== staleRaw) {
    // We moved a fresh lock another process had just taken: put it back.
    try {
      linkSync(aside, lock);
    } catch {
      /* lock was re-created meanwhile; the other holder keeps it */
    }
  }
  try {
    unlinkSync(aside);
  } catch {
    /* ignore */
  }
}

const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms: number): void {
  Atomics.wait(sleepBuf, 0, 0, ms);
}
