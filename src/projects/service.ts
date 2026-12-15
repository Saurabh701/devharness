/**
 * Project registry. Registering a project stores metadata only. Removing a
 * registration never touches the project directory.
 */
import { homedir } from 'node:os';
import { basename, dirname, parse } from 'node:path';
import { realpathSync } from 'node:fs';
import type { App } from '../app.js';
import type { Row } from '../database/db.js';
import { canonicalDir, isInside, readFileNoFollow } from '../security/fs-safe.js';
import { sha256 } from '../security/integrity.js';
import { Git } from '../worktrees/git.js';
import { assertSlug, nowIso, slugify } from '../util/ids.js';
import { conflict, notFound, securityBlocked, usageError } from '../util/errors.js';

export interface Project {
  id: string;
  path: string;
  preferredAccount: string | null;
  createdAt: string;
  lastActivityAt: string | null;
  settingsTrustHash: string | null;
}

const toProject = (r: Row): Project => ({
  id: String(r.id),
  path: String(r.path),
  preferredAccount: r.preferred_account === null ? null : String(r.preferred_account),
  createdAt: String(r.created_at),
  lastActivityAt: r.last_activity_at === null ? null : String(r.last_activity_at),
  settingsTrustHash: r.settings_trust_hash === null ? null : String(r.settings_trust_hash),
});

/** System locations that must never be registered as a project. */
/**
 * System and container directories that must never be a project root, compared
 * after canonicalisation. Each entry is also resolved (macOS: /etc ->
 * /private/etc), and the home directory and its parent are added.
 */
function forbiddenRoots(home: string): Set<string> {
  const out = new Set<string>([home, dirname(home)]);
  for (const p of FORBIDDEN_EXACT) {
    out.add(p);
    try {
      out.add(realpathSync(p));
    } catch {
      /* absent on this system */
    }
  }
  return out;
}

const FORBIDDEN_EXACT = [
  '/',
  '/bin',
  '/sbin',
  '/usr',
  '/etc',
  '/var',
  '/System',
  '/Library',
  '/private',
  '/opt',
  '/tmp',
  '/private/etc',
  '/private/var',
  '/private/tmp',
  '/Volumes',
  '/Users',
  '/home',
  '/Applications',
  '/dev',
  '/proc',
  '/root',
];

export interface SettingsState {
  files: string[];
  hash: string | null;
  trusted: boolean;
}

export class ProjectService {
  readonly git = new Git();
  constructor(private readonly app: App) {}

  list(): Project[] {
    return (this.app.db.prepare('SELECT * FROM projects ORDER BY id').all() as Row[]).map(
      toProject,
    );
  }

  find(id: string): Project | null {
    const r = this.app.db.prepare('SELECT * FROM projects WHERE id = ?').get(id) as Row | undefined;
    return r ? toProject(r) : null;
  }

  get(id: string): Project {
    const p = this.find(id);
    if (!p)
      throw notFound(`Unknown project "${id}".`, 'List projects with: devharness project list');
    return p;
  }

  /** Explicit name, else the selected project, else the project containing the cwd. */
  resolve(id?: string | null, cwd = process.cwd()): Project {
    if (id) return this.get(id);
    const current = this.app.config.preferences.current_project;
    let real: string | null = null;
    try {
      real = canonicalDir(cwd);
    } catch {
      /* ignore */
    }
    if (real) {
      const byCwd = this.list()
        .filter((p) => isInside(p.path, real!))
        .sort((a, b) => b.path.length - a.path.length)[0];
      if (byCwd) return byCwd;
    }
    if (current) {
      const p = this.find(current);
      if (p) return p;
    }
    throw usageError(
      'No project selected.',
      'Pass --project <name>, run inside a registered project, or run: devharness project use <name>',
    );
  }

  validatePath(input: string): string {
    const real = canonicalDir(input);
    const home = canonicalDir(homedir());
    if (forbiddenRoots(home).has(real) || parse(real).root === real)
      throw securityBlocked(
        `Refusing to register ${real} as a project.`,
        'Register a specific repository directory.',
      );
    if (isInside(this.app.paths.home, real) || isInside(real, this.app.paths.home))
      throw securityBlocked('A project cannot contain or live inside the DevHarness directory.');
    return real;
  }

  async add(
    input: string,
    opts: { name?: string; account?: string } = {},
  ): Promise<Project & { isGit: boolean }> {
    const path = this.validatePath(input);
    const id = assertSlug(opts.name ?? slugify(basename(path)), 'project name');
    if (this.find(id))
      throw conflict(`A project named "${id}" already exists.`, 'Choose another name with --name.');
    const dup = this.app.db.prepare('SELECT id FROM projects WHERE path = ?').get(path) as
      Row | undefined;
    if (dup) throw conflict(`This directory is already registered as "${String(dup.id)}".`);
    if (opts.account) this.assertAccount(opts.account);
    const isGit = await this.git.isRepo(path);
    this.app.db
      .prepare('INSERT INTO projects (id, path, preferred_account, created_at) VALUES (?, ?, ?, ?)')
      .run(id, path, opts.account ?? null, nowIso());
    this.app.audit.record('project.add', { project: id, path, git: isGit });
    return { ...this.get(id), isGit };
  }

  private assertAccount(id: string): void {
    if (!this.app.config.accounts.some((a) => a.id === id))
      throw notFound(`Unknown account "${id}".`);
  }

  use(id: string): Project {
    const p = this.get(id);
    this.app.updateConfig(
      (cfg) => {
        cfg.preferences.current_project = id;
      },
      'project.use',
      { project: id },
    );
    return p;
  }

  setPreferredAccount(id: string, account: string | null): Project {
    this.get(id);
    if (account) this.assertAccount(account);
    this.app.db.prepare('UPDATE projects SET preferred_account = ? WHERE id = ?').run(account, id);
    this.app.audit.record('project.account', { project: id, account });
    return this.get(id);
  }

  touch(id: string): void {
    this.app.db.prepare('UPDATE projects SET last_activity_at = ? WHERE id = ?').run(nowIso(), id);
  }

  /** Unregister. The project directory and its .devharness/ files are left in place. */
  remove(id: string): Project {
    const p = this.get(id);
    const active = this.app.db
      .prepare(
        "SELECT COUNT(*) AS n FROM sessions WHERE project_id = ? AND status IN ('starting','running','paused')",
      )
      .get(id) as Row;
    if (Number(active.n) > 0)
      throw conflict(`Project "${id}" has active sessions. Stop them first.`);
    // Re-registering a project under a new name must not shed its security events.
    const open = this.app.events.blockingFor(id).filter((e) => e.projectId === id);
    if (open.length)
      throw securityBlocked(
        `Project "${id}" has ${open.length} open security event(s): ${open.map((e) => e.id).join(', ')}`,
        'Investigate and acknowledge them first: devharness security events',
      );
    this.app.db.prepare('DELETE FROM projects WHERE id = ?').run(id);
    if (this.app.config.preferences.current_project === id) {
      this.app.updateConfig(
        (cfg) => {
          if (cfg.preferences.current_project === id) cfg.preferences.current_project = null;
        },
        'project.remove',
        { project: id },
      );
    }
    this.app.audit.record('project.remove', { project: id, path: p.path });
    return p;
  }

  /** Repository files that can change agent behaviour, and whether the user trusted this exact content. */
  settingsState(project: Project, cwd = project.path): SettingsState {
    const files = this.app.provider.projectSettingsFiles(cwd);
    if (files.length === 0) return { files, hash: null, trusted: true };
    const parts = files.map((f) => {
      let body: string;
      try {
        body = readFileNoFollow(f, 1024 * 1024);
      } catch (e) {
        body = `unreadable: ${(e as Error).message}`;
      }
      return `${f.slice(cwd.length)}\n${body}`;
    });
    const hash = sha256(parts.join('\n\0\n'));
    return { files, hash, trusted: project.settingsTrustHash === hash };
  }

  trust(project: Project, hash: string): void {
    this.app.db
      .prepare('UPDATE projects SET settings_trust_hash = ?, settings_trusted_at = ? WHERE id = ?')
      .run(hash, nowIso(), project.id);
    this.app.audit.record('project.trust_settings', { project: project.id, hash });
  }

  async inspect(id: string) {
    const p = this.get(id);
    const isGit = await this.git.isRepo(p.path);
    const sessions = this.app.db
      .prepare(
        "SELECT id, account_id, status FROM sessions WHERE project_id = ? AND status IN ('starting','running','paused')",
      )
      .all(id) as Row[];
    const worktrees = this.app.db
      .prepare(
        'SELECT name, branch, path FROM worktrees WHERE project_id = ? AND removed_at IS NULL',
      )
      .all(id) as Row[];
    return {
      project: p,
      git: isGit
        ? {
            branch: await this.git.branch(p.path),
            head: await this.git.head(p.path),
            dirtyFiles: (await this.git.status(p.path)).length,
          }
        : null,
      activeSessions: sessions.map((s) => ({
        id: String(s.id),
        account: String(s.account_id),
        status: String(s.status),
      })),
      worktrees: worktrees.map((w) => ({
        name: String(w.name),
        branch: String(w.branch),
        path: String(w.path),
      })),
      settings: this.settingsState(p),
    };
  }
}
