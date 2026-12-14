import { existsSync } from 'node:fs';
import type { Command } from 'commander';
import { action, json, type CliContext } from '../shared.js';
import { paint, table } from '../io.js';
import { APP_VERSION, type App } from '../../app.js';
import { ensurePrivateDir } from '../../security/fs-safe.js';
import { defaultConfig } from '../../config/schema.js';
import { saveConfig } from '../../config/config.js';
import { SecurityService } from '../../security/service.js';
import { AccountService } from '../../accounts/service.js';
import { assertNotRoot } from '../../process/exec.js';
import { Git } from '../../worktrees/git.js';
import { quickCheck } from '../../database/db.js';

export function initialize(app: App): { createdConfig: boolean; baselined: boolean } {
  assertNotRoot();
  const p = app.paths;
  for (const d of [
    p.home,
    p.accounts,
    p.projects,
    p.worktrees,
    p.data,
    p.backups,
    p.logs,
    p.security,
    p.canaries,
    p.evidence,
  ])
    ensurePrivateDir(d);
  let createdConfig = false;
  if (!existsSync(p.config)) {
    saveConfig(p.config, defaultConfig());
    createdConfig = true;
  } else {
    void app.config; // validates; never overwritten
  }
  void app.db;
  const security = new SecurityService(app);
  security.ensureCanaries();
  let baselined = false;
  if (!existsSync(p.integrityManifest)) {
    app.rebaseline();
    baselined = true;
  }
  app.audit.record('init', { createdConfig, baselined, version: APP_VERSION });
  return { createdConfig, baselined };
}

export function registerSystem(program: Command, ctx: CliContext): void {
  const { io } = ctx;

  program
    .command('init')
    .description(
      'Create ~/.devharness (config, database, canaries, integrity baseline). Never overwrites existing files.',
    )
    .action(
      action(
        ctx,
        (app) => {
          const r = initialize(app);
          io.out(`DevHarness ${APP_VERSION} initialised at ${app.paths.home}`);
          io.out(
            r.createdConfig
              ? `  created  ${app.paths.config} (security mode: STRICT)`
              : `  kept     existing ${app.paths.config}`,
          );
          io.out(`  database ${app.paths.database}`);
          io.out(
            r.baselined
              ? '  integrity baseline recorded'
              : '  existing integrity baseline kept (check with: devharness security verify)',
          );
          io.out(`  canaries ${app.canaries.list().length} planted`);
          io.out('');
          io.out('Next steps:');
          io.out('  devharness doctor');
          io.out('  devharness account add personal');
          io.out('  devharness account login personal');
          io.out('  devharness project add ~/code/myproject');
        },
        { requireInit: false },
      ),
    );

  program
    .command('doctor')
    .description('Check the installation, dependencies, permissions and security state')
    .option('--no-auth', 'skip per-account authentication status checks')
    .option('--json', 'output JSON')
    .action(
      action(
        ctx,
        async (app, opts: { auth: boolean; json?: boolean }) => {
          type Check = { check: string; status: 'ok' | 'warn' | 'fail'; detail: string };
          const checks: Check[] = [];
          const add = (check: string, status: Check['status'], detail: string) =>
            checks.push({ check, status, detail });

          const [maj, min] = process.versions.node.split('.').map(Number) as [number, number];
          add(
            'node',
            maj > 22 || (maj === 22 && min >= 13) ? 'ok' : 'fail',
            `v${process.versions.node} (requires >= 22.13)`,
          );
          add(
            'user',
            typeof process.getuid === 'function' && process.getuid() === 0 ? 'fail' : 'ok',
            'not running as root',
          );
          const git = new Git();
          add(
            'git',
            git.available() ? 'ok' : 'warn',
            git.available() ? git.path() : 'not found (worktrees and Git context unavailable)',
          );

          let exe: string | null = null;
          try {
            const v = app.provider.locate(
              app.config.providers.claude_code.executable,
              app.env.PATH,
            );
            exe = v?.realPath ?? null;
          } catch (e) {
            add('claude', 'fail', (e as Error).message);
          }
          if (exe)
            add(
              'claude',
              'ok',
              `${exe} (${(await app.provider.version(exe)) ?? 'unknown version'})`,
            );
          else if (!checks.some((c) => c.check === 'claude'))
            add('claude', 'fail', `not found. ${app.provider.installHelp}`);

          if (!app.initialized) {
            add('init', 'fail', `not initialised at ${app.paths.home} (run: devharness init)`);
          } else {
            add(
              'config',
              'ok',
              `${app.paths.config} (mode: ${app.config.security.mode.toUpperCase()})`,
            );
            const sec = new SecurityService(app);
            const db = quickCheck(app.db);
            add('database', db === 'ok' ? 'ok' : 'fail', db === 'ok' ? 'integrity ok' : db);
            const perms = sec.status().permissions;
            add(
              'permissions',
              perms.length ? 'fail' : 'ok',
              perms.length ? perms.map((p) => `${p.path} ${p.problem}`).join('; ') : 'owner-only',
            );
            const integ = app.verifyIntegrity();
            add(
              'integrity',
              integ.ok ? 'ok' : 'fail',
              integ.ok
                ? `${integ.checked} protected files verified`
                : integ.findings.map((f) => `${f.label}: ${f.problem}`).join('; '),
            );
            const audit = app.audit.verify();
            add(
              'audit log',
              audit.ok ? 'ok' : 'fail',
              audit.ok
                ? `${audit.count} records, chain intact`
                : audit.problems.slice(0, 3).join('; '),
            );
            add(
              'canaries',
              app.canaries.list().length ? 'ok' : 'warn',
              `${app.canaries.list().length} planted`,
            );
            const open = app.events.list({ openOnly: true });
            add(
              'security events',
              open.length ? 'warn' : 'ok',
              open.length ? `${open.length} open (devharness security events)` : 'none open',
            );
            const accounts = new AccountService(app);
            const list = accounts.list();
            if (!list.length)
              add('accounts', 'warn', 'none registered (devharness account add <id>)');
            for (const a of list) {
              if (!existsSync(a.dir)) {
                add(`account ${a.id}`, 'fail', 'profile directory missing');
                continue;
              }
              if (opts.auth && exe) {
                const st = await accounts.status(a.id);
                add(
                  `account ${a.id}`,
                  st.loggedIn ? 'ok' : 'warn',
                  st.error
                    ? st.error
                    : st.loggedIn
                      ? `logged in (${st.authMethod ?? 'unknown method'})`
                      : `not logged in (devharness account login ${a.id})`,
                );
              } else
                add(
                  `account ${a.id}`,
                  'ok',
                  `${a.enabled ? 'enabled' : 'disabled'}, profile ${a.dir}`,
                );
            }
          }
          if (opts.json) json(io, checks);
          else {
            io.out(
              table(
                checks.map((c) => [
                  c.status === 'ok'
                    ? paint(io, 'green', 'ok  ')
                    : c.status === 'warn'
                      ? paint(io, 'yellow', 'warn')
                      : paint(io, 'red', 'FAIL'),
                  c.check,
                  c.detail,
                ]),
              ),
            );
          }
          return checks.some((c) => c.status === 'fail') ? 1 : 0;
        },
        { requireInit: false },
      ),
    );
}
