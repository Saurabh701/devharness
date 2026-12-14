/**
 * Minimal, hardened Git CLI wrapper.
 *
 * Repository configuration is untrusted input. Every invocation disables
 * the config-driven execution paths that read-only commands can otherwise
 * trigger (fsmonitor, hooks, external diff, textconv, pager). DevHarness never
 * commits, pushes, resets or deletes branches.
 */
import { findOnPath, minimalEnv, runCapture, type RunResult } from '../process/exec.js';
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
];

export class Git {
  private exe: string | null = null;

  path(): string {
    if (!this.exe) {
      this.exe = findOnPath('git');
      if (!this.exe)
        throw new DevHarnessError(
          'git was not found on PATH.',
          ExitCode.DEPENDENCY_MISSING,
          'Install Git.',
        );
    }
    return this.exe;
  }

  available(): boolean {
    return findOnPath('git') !== null;
  }

  run(cwd: string, args: string[], timeoutMs = 30_000): Promise<RunResult> {
    return runCapture(this.path(), [...HARDENING, ...args], {
      cwd,
      env: minimalEnv({ GIT_PAGER: 'cat', GIT_OPTIONAL_LOCKS: '0' }),
      timeoutMs,
    });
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
    const r = await this.run(cwd, ['status', '--porcelain=v1', '--untracked-files=normal']);
    return r.code === 0 ? r.stdout.split('\n').filter(Boolean) : [];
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
