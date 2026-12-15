/**
 * Git worktree isolation (opt-in per session).
 *
 * Worktrees live under ~/.devharness/worktrees/<project>/<name>, outside the
 * repository, so they never appear as untracked files in the main checkout.
 * DevHarness never commits, pushes, deletes branches or force-removes a dirty
 * worktree without an explicit, separate confirmation.
 */
import { existsSync } from 'node:fs';
import type { App } from '../app.js';
import type { Row } from '../database/db.js';
import type { Project } from '../projects/service.js';
import { Git } from './git.js';
import { ensurePrivateDir, safeJoin } from '../security/fs-safe.js';
import { assertSlug, nowIso, shortId } from '../util/ids.js';
import { conflict, DevHarnessError, ExitCode, notFound, usageError } from '../util/errors.js';

export interface Worktree {
  id: string;
  projectId: string;
  name: string;
  path: string;
  branch: string;
  baseRef: string | null;
  createdAt: string;
}

const toWorktree = (r: Row): Worktree => ({
  id: String(r.id),
  projectId: String(r.project_id),
  name: String(r.name),
  path: String(r.path),
  branch: String(r.branch),
  baseRef: r.base_ref === null ? null : String(r.base_ref),
  createdAt: String(r.created_at),
});

export interface CreateWorktreeOptions {
  name: string;
  branch?: string;
  base?: string;
  /** Check out an existing branch instead of creating a new one. */
  existingBranch?: boolean;
}

export class WorktreeService {
  readonly git = new Git();
  constructor(private readonly app: App) {}

  list(p: Project): Worktree[] {
    return (
      this.app.db
        .prepare(
          'SELECT * FROM worktrees WHERE project_id = ? AND removed_at IS NULL ORDER BY created_at',
        )
        .all(p.id) as Row[]
    ).map(toWorktree);
  }

  get(p: Project, name: string): Worktree {
    const r = this.app.db
      .prepare('SELECT * FROM worktrees WHERE project_id = ? AND name = ? AND removed_at IS NULL')
      .get(p.id, name) as Row | undefined;
    if (!r)
      throw notFound(
        `Unknown worktree "${name}" for project ${p.id}.`,
        `List with: devharness worktree list --project ${p.id}`,
      );
    return toWorktree(r);
  }

  async create(
    p: Project,
    opts: CreateWorktreeOptions,
  ): Promise<Worktree & { uncommittedInMain: number }> {
    assertSlug(opts.name, 'worktree name');
    if (!(await this.git.isRepo(p.path)))
      throw usageError(`Project ${p.id} is not a Git repository.`);
    const branch = opts.branch ?? `devharness/${opts.name}`;
    await this.git.assertValidBranch(p.path, branch);
    if (opts.base) {
      if (opts.base.startsWith('-')) throw usageError(`Invalid base ref: ${opts.base}`);
      const r = await this.git.run(p.path, [
        'rev-parse',
        '--verify',
        '--quiet',
        `${opts.base}^{commit}`,
      ]);
      if (r.code !== 0) throw usageError(`Base ref not found: ${opts.base}`);
    }
    const exists = await this.git.branchExists(p.path, branch);
    if (exists && !opts.existingBranch)
      throw conflict(
        `Branch "${branch}" already exists; DevHarness will not overwrite it.`,
        'Pass --existing to check out the existing branch, or choose another --branch.',
      );
    if (!exists && opts.existingBranch) throw notFound(`Branch "${branch}" does not exist.`);
    if (exists) {
      const used = (await this.git.worktreeList(p.path)).find((w) => w.branch === branch);
      if (used) throw conflict(`Branch "${branch}" is already checked out at ${used.path}.`);
    }
    const prow = this.app.db
      .prepare('SELECT 1 FROM worktrees WHERE project_id = ? AND name = ? AND removed_at IS NULL')
      .get(p.id, opts.name);
    if (prow) throw conflict(`Worktree "${opts.name}" already exists for ${p.id}.`);
    const parent = safeJoin(this.app.paths.worktrees, p.id);
    ensurePrivateDir(this.app.paths.worktrees);
    ensurePrivateDir(parent);
    const path = safeJoin(parent, opts.name);
    if (existsSync(path)) throw conflict(`Path already exists: ${path}`);
    const uncommittedInMain = (await this.git.status(p.path)).length;
    const args = exists
      ? ['worktree', 'add', '--', path, branch]
      : ['worktree', 'add', '-b', branch, '--', path, opts.base ?? 'HEAD'];
    const r = await this.git.run(p.path, args, 120_000);
    if (r.code !== 0)
      throw new DevHarnessError(`git worktree add failed: ${r.stderr.trim()}`, ExitCode.GENERAL);
    const id = `wt-${shortId(4)}`;
    this.app.db
      .prepare(
        'INSERT INTO worktrees (id, project_id, name, path, branch, base_ref, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      )
      .run(id, p.id, opts.name, path, branch, opts.base ?? null, nowIso());
    this.app.audit.record('worktree.create', {
      project: p.id,
      worktree: opts.name,
      branch,
      path,
      newBranch: !exists,
    });
    return { ...this.get(p, opts.name), uncommittedInMain };
  }

  async inspect(p: Project, name: string) {
    const w = this.get(p, name);
    const present = existsSync(w.path);
    const sessions = this.app.db
      .prepare(
        "SELECT id, account_id, status FROM sessions WHERE worktree_id = ? AND status IN ('starting','running','paused')",
      )
      .all(w.id) as Row[];
    return {
      worktree: w,
      present,
      branch: present ? await this.git.branch(w.path) : null,
      head: present ? await this.git.head(w.path) : null,
      dirty: present ? await this.git.status(w.path) : [],
      ignored: present ? (await this.ignoredFiles(w.path)).slice(0, 1000) : [],
      activeSessions: sessions.map((s) => String(s.id)),
    };
  }

  private async ignoredFiles(path: string): Promise<string[]> {
    try {
      return (await this.git.statusOrThrow(path, true))
        .filter((l) => l.startsWith('!! '))
        .map((l) => l.slice(3));
    } catch {
      return [];
    }
  }

  /** Remove a worktree via `git worktree remove`. Never deletes the branch. */
  async remove(p: Project, name: string, force = false): Promise<Worktree> {
    const info = await this.inspect(p, name);
    if (info.activeSessions.length)
      throw conflict(`Worktree "${name}" has active sessions: ${info.activeSessions.join(', ')}`);
    if (info.present) {
      // Fail closed: if git cannot report the state, do not assume it is clean.
      const all = await this.git.statusOrThrow(info.worktree.path, true);
      const dirty = all.filter((l) => !l.startsWith('!! '));
      const ignored = all.filter((l) => l.startsWith('!! '));
      if ((dirty.length || ignored.length) && !force)
        throw conflict(
          `Worktree "${name}" has ${dirty.length} uncommitted change(s) and ${ignored.length} ignored file(s) (e.g. .env) that removal would delete.`,
          'Commit, stash or move them, or pass --force (you will be asked to confirm).',
        );
      const args = ['worktree', 'remove', ...(force ? ['--force'] : []), '--', info.worktree.path];
      const r = await this.git.run(p.path, args, 120_000);
      if (r.code !== 0)
        throw new DevHarnessError(
          `git worktree remove failed: ${r.stderr.trim()}`,
          ExitCode.GENERAL,
        );
    }
    this.app.db
      .prepare('UPDATE worktrees SET removed_at = ? WHERE id = ?')
      .run(nowIso(), info.worktree.id);
    this.app.audit.record('worktree.remove', {
      project: p.id,
      worktree: name,
      forced: force,
      branchKept: info.worktree.branch,
    });
    return info.worktree;
  }
}
