/**
 * Process primitives. Every child process DevHarness starts goes through here:
 *  - executables are resolved to canonical absolute paths and validated;
 *  - arguments are always arrays (spawn/execFile, never a shell);
 *  - environments are built explicitly by the caller (see security/env.ts).
 */
import { tmpdir } from 'node:os';
import { sanitizePath } from '../security/env.js';
import { execFile, spawn, type ChildProcess, type StdioOptions } from 'node:child_process';
import { accessSync, constants, existsSync, realpathSync, statSync } from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';
import { DevHarnessError, ExitCode, securityBlocked } from '../util/errors.js';

export interface ValidatedExecutable {
  path: string;
  realPath: string;
}

/** Validate that a path is a regular, executable file not writable by other users. */
export function validateExecutable(p: string): ValidatedExecutable {
  if (!isAbsolute(p)) throw securityBlocked(`Executable path must be absolute: ${p}`);
  if (p.includes('\0')) throw securityBlocked('Executable path contains a NUL byte.');
  if (!existsSync(p))
    throw new DevHarnessError(`Executable not found: ${p}`, ExitCode.DEPENDENCY_MISSING);
  const realPath = realpathSync(p);
  const st = statSync(realPath);
  if (!st.isFile()) throw securityBlocked(`Not a regular file: ${realPath}`);
  accessSync(realPath, constants.X_OK);
  if ((st.mode & 0o002) !== 0)
    throw securityBlocked(`Refusing world-writable executable: ${realPath}`);
  const uid = typeof process.getuid === 'function' ? process.getuid() : undefined;
  if (uid !== undefined && st.uid !== uid && st.uid !== 0)
    throw securityBlocked(`Executable is owned by another user (uid ${st.uid}): ${realPath}`);
  return { path: p, realPath };
}

/**
 * Find an executable on PATH without invoking a shell. Relative PATH entries
 * (including "" and ".") are ignored so a repository cannot shadow a binary.
 */
export function findOnPath(name: string, envPath = process.env.PATH ?? ''): string | null {
  if (name.includes('/') || name.includes('\\')) return null;
  for (const dir of envPath.split(delimiter)) {
    if (!dir || !isAbsolute(dir)) continue;
    const candidate = join(dir, name);
    try {
      const st = statSync(candidate);
      if (st.isFile()) {
        accessSync(candidate, constants.X_OK);
        return candidate;
      }
    } catch {
      /* keep looking */
    }
  }
  return null;
}

export interface RunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export interface RunOptions {
  cwd?: string;
  env?: Record<string, string>;
  timeoutMs?: number;
  maxBuffer?: number;
  input?: string;
}

/** Run a command to completion and capture output. Never throws on non-zero exit. */
export function runCapture(
  file: string,
  args: string[],
  opts: RunOptions = {},
): Promise<RunResult> {
  return new Promise((resolvePromise, reject) => {
    const child = execFile(
      file,
      args,
      {
        // Default to a neutral directory, never the (possibly untrusted) current one.
        cwd: opts.cwd ?? tmpdir(),
        env: opts.env ?? minimalEnv(),
        timeout: opts.timeoutMs ?? 30_000,
        maxBuffer: opts.maxBuffer ?? 8 * 1024 * 1024,
        windowsHide: true,
        shell: false,
      },
      (err, stdout, stderr) => {
        if (err && typeof (err as NodeJS.ErrnoException).code === 'string') {
          const code = (err as NodeJS.ErrnoException).code;
          if (code === 'ENOENT') {
            reject(
              new DevHarnessError(`Executable not found: ${file}`, ExitCode.DEPENDENCY_MISSING),
            );
            return;
          }
        }
        const exit = err ? (typeof err.code === 'number' ? err.code : 1) : 0;
        resolvePromise({ code: exit, stdout: String(stdout), stderr: String(stderr) });
      },
    );
    if (opts.input !== undefined) child.stdin?.end(opts.input);
  });
}

/** Minimal environment for helper commands such as git. */
export function minimalEnv(extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {};
  for (const k of ['PATH', 'HOME', 'USER', 'LANG', 'TMPDIR', 'SSH_AUTH_SOCK']) {
    const v = k === 'PATH' ? sanitizePath(process.env.PATH) : process.env[k];
    if (v !== undefined) env[k] = v;
  }
  // Keep git deterministic and non-interactive.
  env.GIT_TERMINAL_PROMPT = '0';
  env.LC_ALL = 'C';
  return { ...env, ...extra };
}

export interface SpawnOptions {
  cwd: string;
  env: Record<string, string>;
  stdio?: StdioOptions;
}

export function spawnChild(file: string, args: string[], opts: SpawnOptions): ChildProcess {
  return spawn(file, args, {
    cwd: opts.cwd,
    env: opts.env,
    stdio: opts.stdio ?? 'inherit',
    shell: false,
    detached: false,
    windowsHide: true,
  });
}

export function assertNotRoot(): void {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    throw securityBlocked(
      'DevHarness must not run as root.',
      'Run it as your normal user account. Coding agents must never run with root privileges.',
    );
  }
}
