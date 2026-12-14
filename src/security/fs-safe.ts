/**
 * Filesystem primitives that defend against path traversal, symlink attacks and
 * unexpected file replacement. Every DevHarness write goes through this module.
 */
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep, basename } from 'node:path';
import { randomBytes } from 'node:crypto';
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
  chmodSync(file, mode);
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

/** Read a regular file without following a symlink at the final component. */
export function readFileNoFollow(file: string, maxBytes = 5 * 1024 * 1024): string {
  const st = lstatSync(file);
  if (st.isSymbolicLink()) throw securityBlocked(`Refusing to read through symlink ${file}`);
  if (!st.isFile()) throw securityBlocked(`Not a regular file: ${file}`);
  if (st.size > maxBytes) throw securityBlocked(`File too large (${st.size} bytes): ${file}`);
  return readFileSync(file, 'utf8');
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
 * (config.yaml, context documents). The lock file is created with O_EXCL and
 * holds the owner's PID; a lock whose owner is dead is taken over.
 */
export function withFileLock<T>(target: string, fn: () => T, timeoutMs = 10_000): T {
  const lock = `${target}.lock`;
  const deadline = Date.now() + timeoutMs;
  let fd: number | undefined;
  while (fd === undefined) {
    try {
      fd = openSync(
        lock,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0),
        FILE_MODE,
      );
      writeSync(fd, String(process.pid));
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
      let owner = 0;
      try {
        owner = Number(readFileSync(lock, 'utf8').trim());
      } catch {
        /* being created or removed; retry */
      }
      if (owner > 0 && !pidAlive(owner)) {
        try {
          unlinkSync(lock);
        } catch {
          /* someone else took it over */
        }
        continue;
      }
      if (Date.now() > deadline)
        throw new DevHarnessError(
          `Timed out waiting for lock ${lock}`,
          ExitCode.CONFLICT,
          'If no other DevHarness command is running, delete the lock file.',
        );
      sleepSync(25);
    }
  }
  try {
    return fn();
  } finally {
    closeSync(fd);
    try {
      unlinkSync(lock);
    } catch {
      /* ignore */
    }
  }
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

const sleepBuf = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms: number): void {
  Atomics.wait(sleepBuf, 0, 0, ms);
}
