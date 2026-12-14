import type { Command } from 'commander';
import { action, json, parseIntOpt, yesOpt, type CliContext } from '../shared.js';
import { paint, requireConfirm, table } from '../io.js';
import { AccountService } from '../../accounts/service.js';

export function registerAccount(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const account = program
    .command('account')
    .description('Manage independently authenticated Claude Code account profiles');

  account
    .command('add <id>')
    .description('Register an account profile with its own native configuration directory')
    .option('-n, --name <name>', 'display name')
    .option('-p, --priority <n>', 'priority (1 = highest); used only to suggest a default')
    .action(
      action(ctx, (app, id: string, opts: { name?: string; priority?: string }) => {
        const a = new AccountService(app).add(
          id,
          opts.name,
          opts.priority ? parseIntOpt(opts.priority, 'priority') : undefined,
        );
        io.out(`Added account "${a.id}" (priority ${a.priority}).`);
        io.out(`Profile directory: ${a.dir}`);
        io.out(`Next: devharness account login ${a.id}`);
      }),
    );

  account
    .command('login <id>')
    .description('Run the official Claude Code login flow inside this account profile')
    .action(
      action(ctx, async (app, id: string) => {
        const svc = new AccountService(app);
        const a = svc.get(id);
        io.out(`Starting the official login flow for "${a.id}" (CLAUDE_CONFIG_DIR=${a.dir}).`);
        io.out('DevHarness does not see or store your credentials.');
        const code = await svc.login(id, 'login');
        if (code === 0) {
          const st = await svc.status(id);
          io.out(
            st.loggedIn
              ? paint(io, 'green', `Account "${id}" is logged in.`)
              : `Login finished; status: ${st.loggedIn === false ? 'not logged in' : 'unknown'}.`,
          );
        }
        return code;
      }),
    );

  account
    .command('logout <id>')
    .description('Run the official Claude Code logout flow for this account profile')
    .action(action(ctx, async (app, id: string) => new AccountService(app).login(id, 'logout')));

  account
    .command('status [id]')
    .description('Show safe authentication status (logged in, method) from the official CLI')
    .option('--json', 'output JSON')
    .action(
      action(ctx, async (app, id: string | undefined, opts: { json?: boolean }) => {
        const svc = new AccountService(app);
        const ids = id ? [svc.get(id).id] : svc.list().map((a) => a.id);
        const rows = [];
        for (const i of ids) rows.push({ id: i, ...(await svc.status(i)) });
        if (opts.json) return json(io, rows);
        io.out(
          table(
            rows.map((r) => [
              r.id,
              r.error ? `unknown (${r.error})` : r.loggedIn ? 'logged in' : 'not logged in',
              r.authMethod ?? '',
              r.subscriptionType ?? '',
            ]),
            ['ACCOUNT', 'STATUS', 'METHOD', 'PLAN'],
          ),
        );
      }),
    );

  account
    .command('list')
    .alias('ls')
    .description('List account profiles')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { json?: boolean }) => {
        const list = new AccountService(app).list();
        if (opts.json) return json(io, list);
        if (!list.length) return io.out('No accounts. Add one with: devharness account add <id>');
        io.out(
          table(
            list.map((a) => [
              a.isDefault ? '*' : ' ',
              a.id,
              a.name,
              String(a.priority),
              a.enabled ? 'enabled' : 'disabled',
              a.lastLoggedIn === null ? '?' : a.lastLoggedIn ? 'yes' : 'no',
              a.lastUsedAt?.slice(0, 16) ?? '-',
            ]),
            [' ', 'ID', 'NAME', 'PRIORITY', 'STATE', 'LOGGED IN', 'LAST USED'],
          ),
        );
        io.out(
          paint(io, 'dim', '* = default suggestion. Sessions always use the account you choose.'),
        );
      }),
    );

  account
    .command('use <id>')
    .description(
      'Set the default account suggested for new sessions (never switches running sessions)',
    )
    .action(
      action(ctx, (app, id: string) => {
        new AccountService(app).use(id);
        io.out(`Default account is now "${id}". Running sessions are unaffected.`);
      }),
    );

  account
    .command('priority <id> <n>')
    .description(
      'Set suggestion priority (1 = highest). Priority never triggers automatic switching.',
    )
    .action(
      action(ctx, (app, id: string, n: string) => {
        const a = new AccountService(app).update(id, { priority: parseIntOpt(n, 'priority') });
        io.out(`Account "${a.id}" priority set to ${a.priority}.`);
      }),
    );

  for (const [cmd, enabled] of [
    ['enable', true],
    ['disable', false],
  ] as const) {
    account
      .command(`${cmd} <id>`)
      .description(`${enabled ? 'Enable' : 'Disable'} an account for new sessions`)
      .action(
        action(ctx, (app, id: string) => {
          new AccountService(app).update(id, { enabled });
          app.audit.record(`account.${cmd}`, { account: id });
          io.out(`Account "${id}" ${enabled ? 'enabled' : 'disabled'}.`);
        }),
      );
  }

  yesOpt(
    account
      .command('remove <id>')
      .description(
        'Unregister an account. Its native profile directory and login are left untouched.',
      ),
  ).action(
    action(ctx, async (app, id: string, opts: { yes?: boolean }) => {
      const svc = new AccountService(app);
      svc.get(id);
      await requireConfirm(io, `Unregister account "${id}"?`, {
        assumeYes: opts.yes,
        sensitive: app.strict,
        typed: id,
      });
      const { dir } = svc.remove(id);
      io.out(`Account "${id}" unregistered. Its profile directory was NOT deleted: ${dir}`);
      io.out(`To sign it out first, re-add it and run: devharness account logout ${id}`);
    }),
  );
}
