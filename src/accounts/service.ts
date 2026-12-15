/**
 * Account profiles. Each account is a native Claude Code configuration
 * directory (~/.devharness/accounts/<id>) used via CLAUDE_CONFIG_DIR.
 *
 * DevHarness never reads, copies, moves or modifies anything inside these
 * directories. Login and logout run the official CLI interactively; status
 * comes from the official `auth status` command, filtered to safe fields.
 * There is no automatic selection or rotation anywhere in this module.
 */
import { existsSync } from 'node:fs';
import type { App } from '../app.js';
import type { AccountConfig } from '../config/schema.js';
import type { Row } from '../database/db.js';
import { ensurePrivateDir, safeJoin } from '../security/fs-safe.js';
import { buildChildEnv } from '../security/env.js';
import { spawnChild } from '../process/exec.js';
import type { SafeAuthStatus } from '../providers/types.js';
import { assertSlug, nowIso } from '../util/ids.js';
import { conflict, DevHarnessError, ExitCode, notFound, usageError } from '../util/errors.js';

export interface AccountView extends AccountConfig {
  dir: string;
  isDefault: boolean;
  lastUsedAt: string | null;
  lastLoggedIn: boolean | null;
}

export class AccountService {
  constructor(private readonly app: App) {}

  dir(id: string): string {
    assertSlug(id, 'account id');
    return safeJoin(this.app.paths.accounts, id);
  }

  list(): AccountView[] {
    const cfg = this.app.config;
    const activity = new Map(
      (this.app.db.prepare('SELECT * FROM account_activity').all() as Row[]).map((r) => [
        String(r.account_id),
        r,
      ]),
    );
    return [...cfg.accounts]
      .sort((a, b) => a.priority - b.priority || a.id.localeCompare(b.id))
      .map((a) => {
        const act = activity.get(a.id);
        return {
          ...a,
          dir: this.dir(a.id),
          isDefault: cfg.preferences.default_account === a.id,
          lastUsedAt: act?.last_used_at ? String(act.last_used_at) : null,
          lastLoggedIn:
            act?.last_logged_in === null || act?.last_logged_in === undefined
              ? null
              : Number(act.last_logged_in) === 1,
        };
      });
  }

  get(id: string): AccountView {
    const a = this.list().find((x) => x.id === id);
    if (!a)
      throw notFound(`Unknown account "${id}".`, 'List accounts with: devharness account list');
    return a;
  }

  add(id: string, name?: string, priority?: number): AccountView {
    assertSlug(id, 'account id');
    const dir = this.dir(id);
    const reused = existsSync(dir);
    this.app.updateConfig(
      (cfg) => {
        // Checked under the config lock so concurrent adds cannot both succeed.
        if (cfg.accounts.some((a) => a.id === id))
          throw conflict(`Account "${id}" already exists.`);
        ensurePrivateDir(dir);
        const nextPriority =
          priority ??
          (cfg.accounts.length ? Math.max(...cfg.accounts.map((a) => a.priority)) + 1 : 1);
        cfg.accounts.push({
          id,
          name: name ?? id,
          provider: 'claude-code',
          priority: nextPriority,
          enabled: true,
        });
        if (!cfg.preferences.default_account) cfg.preferences.default_account = id;
      },
      'account.add',
      { account: id },
    );
    this.app.audit.record('account.add', { account: id, reusedDirectory: reused });
    return this.get(id);
  }

  /** Unregister an account. Its native directory (and login) are left untouched. */
  remove(id: string): { dir: string } {
    const a = this.get(id);
    const running = this.app.db
      .prepare(
        "SELECT COUNT(*) AS n FROM sessions WHERE account_id = ? AND status IN ('starting','running','paused')",
      )
      .get(id) as Row;
    if (Number(running.n) > 0) throw conflict(`Account "${id}" has active sessions.`);
    this.app.updateConfig(
      (cfg) => {
        cfg.accounts = cfg.accounts.filter((x) => x.id !== id);
        if (cfg.preferences.default_account === id) cfg.preferences.default_account = null;
      },
      'account.remove',
      { account: id },
    );
    this.app.audit.record('account.remove', { account: id });
    return { dir: a.dir };
  }

  update(
    id: string,
    patch: Partial<Pick<AccountConfig, 'priority' | 'enabled' | 'name'>>,
  ): AccountView {
    this.get(id);
    if (
      patch.priority !== undefined &&
      (!Number.isInteger(patch.priority) || patch.priority < 1 || patch.priority > 999)
    )
      throw usageError('Priority must be an integer from 1 to 999 (1 = highest).');
    this.app.updateConfig(
      (cfg) => {
        const a = cfg.accounts.find((x) => x.id === id);
        if (!a) throw notFound(`Unknown account "${id}".`);
        Object.assign(a, patch);
      },
      'account.update',
      { account: id, ...patch },
    );
    return this.get(id);
  }

  /** Explicit user action: make this the suggested default account. */
  use(id: string): AccountView {
    const a = this.get(id);
    if (!a.enabled)
      throw usageError(
        `Account "${id}" is disabled.`,
        `Enable it with: devharness account enable ${id}`,
      );
    this.app.updateConfig(
      (cfg) => {
        cfg.preferences.default_account = id;
      },
      'account.use',
      { account: id },
    );
    this.app.audit.record('account.select', { account: id, scope: 'default' });
    return this.get(id);
  }

  /**
   * Suggest (never choose) an account: project preference, then the default,
   * then the highest-priority enabled account. The caller must still obtain
   * explicit user confirmation.
   */
  suggest(preferred?: string | null): AccountView | null {
    const enabled = this.list().filter((a) => a.enabled);
    return (
      enabled.find((a) => a.id === preferred) ??
      enabled.find((a) => a.isDefault) ??
      enabled[0] ??
      null
    );
  }

  childEnv(id: string): Record<string, string> {
    const sec = this.app.config.security;
    return buildChildEnv(this.app.env, {
      mode: this.app.strict ? 'strict' : 'standard',
      restricted: sec.restricted_environment || this.app.strict,
      passthrough: sec.env_passthrough,
      set: this.app.provider.profileEnv(this.dir(id)),
    }).env;
  }

  requireExecutable(): string {
    const exe = this.app.provider.locate(
      this.app.config.providers.claude_code.executable,
      this.app.env.PATH,
    );
    if (!exe)
      throw new DevHarnessError(
        `${this.app.provider.displayName} (\`${this.app.provider.binaryName}\`) was not found.`,
        ExitCode.DEPENDENCY_MISSING,
        this.app.provider.installHelp,
      );
    return exe.realPath;
  }

  /** Run the official login flow interactively inside this account's profile. */
  async login(id: string, mode: 'login' | 'logout' = 'login'): Promise<number> {
    const a = this.get(id);
    ensurePrivateDir(a.dir);
    const exe = this.requireExecutable();
    this.app.audit.record(`account.${mode}.start`, { account: id });
    const args = mode === 'login' ? this.app.provider.loginArgs() : this.app.provider.logoutArgs();
    const code = await new Promise<number>((resolve) => {
      const child = spawnChild(exe, args, { cwd: a.dir, env: this.childEnv(id), stdio: 'inherit' });
      child.on('exit', (c, sig) => resolve(c ?? (sig ? 128 : 1)));
      child.on('error', () => resolve(1));
    });
    this.app.audit.record(`account.${mode}.end`, { account: id, exitCode: code });
    return code;
  }

  async status(id: string): Promise<SafeAuthStatus> {
    const a = this.get(id);
    if (!existsSync(a.dir)) ensurePrivateDir(a.dir);
    const exe = this.requireExecutable();
    const st = await this.app.provider.authStatus(exe, this.childEnv(id));
    this.app.db
      .prepare(
        `INSERT INTO account_activity (account_id, last_status_at, last_logged_in, last_auth_method)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(account_id) DO UPDATE SET last_status_at = excluded.last_status_at,
           last_logged_in = excluded.last_logged_in, last_auth_method = excluded.last_auth_method`,
      )
      .run(id, nowIso(), st.loggedIn === null ? null : st.loggedIn ? 1 : 0, st.authMethod);
    return st;
  }

  touch(id: string): void {
    this.app.db
      .prepare(
        `INSERT INTO account_activity (account_id, last_used_at) VALUES (?, ?)
         ON CONFLICT(account_id) DO UPDATE SET last_used_at = excluded.last_used_at`,
      )
      .run(id, nowIso());
  }
}
