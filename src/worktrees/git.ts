/**
 * Minimal, hardened Git CLI wrapper.
 *
 * Repository configuration is untrusted input (a repository can arrive with
 * its .git/ directory, and an agent can edit .git/config). Every invocation:
 *  - disables fixed execution paths: fsmonitor, hooks, pager, external diff,
 *    signature verification (gpg programs);
 *  - reads the repository-local config first and blanks every key that names
 *    a program (filter drivers, textconv, diff/merge drivers, ...) with an
 *    empty `-c key=` override, which git treats as "no driver".
 * Driver keys from the user's own global/system config are left alone (they
 * are the user's choice, e.g. Git LFS). DevHarness never commits, pushes,
 * resets or deletes branches.
 */
import {
  findOnPath,
  minimalEnv,
  runCapture,
  validateExecutable,
  type RunResult,
} from '../process/exec.js';
import { DevHarnessError, ExitCode, usageError } from '../util/errors.js';

const HARDENING = [
  '-c',
  'core.fsmonitor=false',
  '-c',
  'core.hooksPath=/dev/null',
  '-c',
  'core.pager=cat',
  '-c',
  'diff.external=',
  '-c',
  'protocol.file.allow=user',
  '-c',
  'log.showSignature=false',
  '-c',
  'gpg.program=',
  '-c',
  'gpg.openpgp.program=',
  '-c',
  'gpg.x509.program=',
  '-c',
  'gpg.ssh.program=',
  '-c',
  'core.sshCommand=',
  '-c',
  'core.askPass=',
];

/** Config keys whose value is a command git may run during local operations. */
const EXECUTABLE_KEY_RE =
  /^(filter\..+\.(clean|smudge|process)|diff\..+\.(textconv|command)|merge\..+\.driver|gpg(\..+)?\.program|core\.(fsmonitor|sshcommand|askpass|editor|hookspath|alternaterefscommand|gitproxy)|sequence\.editor|credential\..*helper|uploadpack\.packobjectshook|pager\..+|alias\..+)$/i;

const SCOPES = new Set(['system', 'global', 'local', 'worktree', 'command', 'unknown']);

/** `-c key=` overrides that neutralise program-valued keys in repo-local config. */
export function neutralisingOverrides(configList: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  // `--show-scope --name-only -z` emits alternating NUL-separated tokens
  // (scope, key); some git versions emit "scope<TAB>key" instead. Accept both.
  const pairs: [string, string][] = [];
  const tokens = configList.split('\0');
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    const tab = t.indexOf('\t');
    if (tab > 0 && SCOPES.has(t.slice(0, tab))) pairs.push([t.slice(0, tab), t.slice(tab + 1)]);
    else if (SCOPES.has(t) && i + 1 < tokens.length) pairs.push([t, tokens[++i]!]);
  }
  for (const [scope, rawKey] of pairs) {
    const key = rawKey.trim();
    if (scope !== 'local' && scope !== 'worktree') continue;
    if (!EXECUTABLE_KEY_RE.test(key) || seen.has(key.toLowerCase())) continue;
    // Keys with fixed overrides above stay as they are.
    if (/^core\.(fsmonitor|hookspath)$/i.test(key)) continue;
    seen.add(key.toLowerCase());
    out.push('-c', `${key}=`);
  }
  return out;
}

export class Git {
  private exe: string | null = null;

  path(): string {
    if (!this.exe) {
      const found = findOnPath('git');
      if (!found)
        throw new DevHarnessError(
          'git was not found on PATH.',
          ExitCode.DEPENDENCY_MISSING,
          'Install Git.',
        );
      this.exe = validateExecutable(found).realPath;
    }
    return this.exe;
  }

  available(): boolean {
    return findOnPath('git') !== null;
  }

  async run(cwd: string, args: string[], timeoutMs = 30_000): Promise<RunResult> {
    const env = minimalEnv({ GIT_PAGER: 'cat', GIT_OPTIONAL_LOCKS: '0' });
    // Reading config never executes anything; re-read on every call because an
    // agent may change .git/config while DevHarness is running.
    const cfg = await runCapture(
      this.path(),
      [...HARDENING, 'config', '--list', '--show-scope', '--name-only', '--includes', '-z'],
      { cwd, env, timeoutMs: 10_000 },
    );
    const extra = cfg.code === 0 ? neutralisingOverrides(cfg.stdout) : [];
    return runCapture(this.path(), [...HARDENING, ...extra, ...args], { cwd, env, timeoutMs });
  }

  async ok(cwd: string, args: string[]): Promise<string> {
    const r = await this.run(cwd, args);
    if (r.code !== 0)
      throw new DevHarnessError(
        `git ${args[0]} failed: ${r.stderr.trim().split('\n')[0] ?? ''}`,
        ExitCode.GENERAL,
      );
    return r.stdout;
  }

  async isRepo(cwd: string): Promise<boolean> {
    if (!this.available()) return false;
    const r = await this.run(cwd, ['rev-parse', '--is-inside-work-tree']);
    return r.code === 0 && r.stdout.trim() === 'true';
  }

  async topLevel(cwd: string): Promise<string | null> {
    const r = await this.run(cwd, ['rev-parse', '--show-toplevel']);
    return r.code === 0 ? r.stdout.trim() : null;
  }

  async branch(cwd: string): Promise<string | null> {
    const r = await this.run(cwd, ['rev-parse', '--abbrev-ref', 'HEAD']);
    if (r.code !== 0) return null;
    const b = r.stdout.trim();
    return b === 'HEAD' ? '(detached)' : b;
  }

  async head(cwd: string): Promise<string | null> {
    const r = await this.run(cwd, ['rev-parse', '--verify', '--quiet', 'HEAD']);
    return r.code === 0 ? r.stdout.trim() : null;
  }

  async status(cwd: string): Promise<string[]> {
    try {
      return await this.statusOrThrow(cwd);
    } catch {
      return [];
    }
  }

  /** Like status(), but fails closed: for decisions such as "is it safe to remove?". */
  async statusOrThrow(cwd: string, ignored = false): Promise<string[]> {
    const r = await this.run(cwd, [
      'status',
      '--porcelain=v1',
      '--untracked-files=normal',
      ...(ignored ? ['--ignored=matching'] : []),
    ]);
    if (r.code !== 0)
      throw new DevHarnessError(
        `git status failed in ${cwd}: ${r.stderr.trim().split('\n')[0] ?? ''}`,
        ExitCode.GENERAL,
      );
    return r.stdout.split('\n').filter(Boolean);
  }

  async diffStat(cwd: string, base?: string | null): Promise<string> {
    const args = ['diff', '--no-ext-diff', '--no-textconv', '--stat=120'];
    if (base) args.push(base);
    const r = await this.run(cwd, args);
    return r.code === 0 ? r.stdout.trim() : '';
  }

  async changedFiles(cwd: string, base?: string | null): Promise<string[]> {
    const files = new Set<string>();
    if (base) {
      const r = await this.run(cwd, [
        'diff',
        '--no-ext-diff',
        '--no-textconv',
        '--name-only',
        `${base}`,
        '--',
      ]);
      if (r.code === 0)
        r.stdout
          .split('\n')
          .filter(Boolean)
          .forEach((f) => files.add(f));
    }
    for (const line of await this.status(cwd)) files.add(line.slice(3));
    return [...files].sort();
  }

  async log(cwd: string, n = 5, range?: string): Promise<string[]> {
    const args = ['log', '--no-color', `--max-count=${n}`, '--format=%h %s'];
    if (range) args.push(range);
    const r = await this.run(cwd, args);
    return r.code === 0 ? r.stdout.split('\n').filter(Boolean) : [];
  }

  async branchExists(cwd: string, branch: string): Promise<boolean> {
    const r = await this.run(cwd, ['show-ref', '--verify', '--quiet', `refs/heads/${branch}`]);
    return r.code === 0;
  }

  async assertValidBranch(cwd: string, branch: string): Promise<void> {
    if (branch.startsWith('-')) throw usageError(`Invalid branch name: ${branch}`);
    const r = await this.run(cwd, ['check-ref-format', '--branch', branch]);
    if (r.code !== 0) throw usageError(`Invalid branch name: ${branch}`);
  }

  async worktreeList(
    cwd: string,
  ): Promise<{ path: string; branch: string | null; head: string | null }[]> {
    const r = await this.run(cwd, ['worktree', 'list', '--porcelain']);
    if (r.code !== 0) return [];
    const out: { path: string; branch: string | null; head: string | null }[] = [];
    let cur: { path: string; branch: string | null; head: string | null } | null = null;
    for (const line of r.stdout.split('\n')) {
      if (line.startsWith('worktree ')) {
        if (cur) out.push(cur);
        cur = { path: line.slice(9), branch: null, head: null };
      } else if (cur && line.startsWith('branch '))
        cur.branch = line.slice(7).replace(/^refs\/heads\//, '');
      else if (cur && line.startsWith('HEAD ')) cur.head = line.slice(5);
    }
    if (cur) out.push(cur);
    return out;
  }
}
