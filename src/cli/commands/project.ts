import type { Command } from 'commander';
import { action, json, yesOpt, type CliContext } from '../shared.js';
import { paint, requireConfirm, table, untrusted } from '../io.js';
import { ProjectService } from '../../projects/service.js';
import { ContextService } from '../../context/service.js';
import { readFileNoFollow } from '../../security/fs-safe.js';
import { redact } from '../../security/redact.js';
import { scanForInjection } from '../../security/injection.js';
import { usageError } from '../../util/errors.js';

export function registerProject(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const project = program
    .command('project')
    .description('Register and manage development projects');

  project
    .command('add <path>')
    .description('Register a project directory (metadata only; nothing in the project is modified)')
    .option('-n, --name <name>', 'project name (default: directory name)')
    .option('-a, --account <id>', 'preferred account to suggest for this project')
    .option(
      '--init-context',
      'also create .devharness/ context files (only missing files are created)',
    )
    .action(
      action(
        ctx,
        async (
          app,
          path: string,
          opts: { name?: string; account?: string; initContext?: boolean },
        ) => {
          const svc = new ProjectService(app);
          const p = await svc.add(path, opts);
          io.out(
            `Registered project "${p.id}" at ${p.path}${p.isGit ? '' : ' (not a Git repository)'}.`,
          );
          if (opts.initContext) {
            const created = new ContextService(app).init(p);
            io.out(
              created.length
                ? `Created context files: ${created.join(', ')}`
                : 'Context files already present.',
            );
          } else io.out(`Create context files with: devharness context rebuild --project ${p.id}`);
          const s = svc.settingsState(p);
          if (s.files.length)
            io.out(
              paint(
                io,
                'yellow',
                `This repository has agent settings files (${s.files.map((f) => f.slice(p.path.length + 1)).join(', ')}). Review them with: devharness project trust ${p.id}`,
              ),
            );
        },
      ),
    );

  project
    .command('list')
    .alias('ls')
    .description('List registered projects')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { json?: boolean }) => {
        const list = new ProjectService(app).list();
        if (opts.json) return json(io, list);
        if (!list.length) return io.out('No projects. Add one with: devharness project add <path>');
        const cur = app.config.preferences.current_project;
        io.out(
          table(
            list.map((p) => [
              p.id === cur ? '*' : ' ',
              p.id,
              p.preferredAccount ?? '-',
              p.lastActivityAt?.slice(0, 16) ?? '-',
              p.path,
            ]),
            [' ', 'NAME', 'ACCOUNT', 'LAST ACTIVITY', 'PATH'],
          ),
        );
      }),
    );

  project
    .command('use <name>')
    .description('Select the current project for commands run outside a project directory')
    .action(
      action(ctx, (app, name: string) => {
        new ProjectService(app).use(name);
        io.out(`Current project: ${name}`);
      }),
    );

  project
    .command('account <name> [account]')
    .description('Set (or with --clear, remove) the preferred account suggested for a project')
    .option('--clear', 'remove the preference')
    .action(
      action(ctx, (app, name: string, accountId: string | undefined, opts: { clear?: boolean }) => {
        if (!accountId && !opts.clear) throw usageError('Give an account id or --clear.');
        new ProjectService(app).setPreferredAccount(name, opts.clear ? null : accountId!);
        io.out(
          opts.clear
            ? `Cleared preferred account for ${name}.`
            : `Preferred account for ${name}: ${accountId}`,
        );
      }),
    );

  project
    .command('inspect [name]')
    .description('Show project details: Git state, sessions, worktrees, context and settings trust')
    .option('--json', 'output JSON')
    .action(
      action(ctx, async (app, name: string | undefined, opts: { json?: boolean }) => {
        const svc = new ProjectService(app);
        const info = await svc.inspect(svc.resolve(name).id);
        const ctxSvc = new ContextService(app);
        if (opts.json)
          return json(io, { ...info, contextInitialised: ctxSvc.exists(info.project) });
        const p = info.project;
        io.out(paint(io, 'bold', p.id));
        io.out(`  Path:              ${p.path}`);
        io.out(
          `  Git:               ${info.git ? `${info.git.branch} @ ${info.git.head?.slice(0, 12) ?? 'no commits'} (${info.git.dirtyFiles} uncommitted)` : 'not a repository'}`,
        );
        io.out(`  Preferred account: ${p.preferredAccount ?? '-'}`);
        io.out(
          `  Context:           ${ctxSvc.exists(p) ? `${p.path}/.devharness` : 'not initialised'}`,
        );
        io.out(`  Last activity:     ${p.lastActivityAt ?? '-'}`);
        io.out(
          `  Active sessions:   ${info.activeSessions.length ? info.activeSessions.map((s) => `${s.id} (${s.account}, ${s.status})`).join(', ') : 'none'}`,
        );
        io.out(
          `  Worktrees:         ${info.worktrees.length ? info.worktrees.map((w) => `${w.name} [${w.branch}]`).join(', ') : 'none'}`,
        );
        const s = info.settings;
        io.out(
          `  Agent settings:    ${s.files.length ? `${s.files.map((f) => f.slice(p.path.length + 1)).join(', ')} (${s.trusted ? 'trusted' : 'NOT trusted'})` : 'none'}`,
        );
      }),
    );

  yesOpt(
    project
      .command('trust [name]')
      .description(
        'Review repository agent settings (.claude/settings*.json, .mcp.json) and trust this exact content',
      ),
  ).action(
    action(ctx, async (app, name: string | undefined, opts: { yes?: boolean }) => {
      const svc = new ProjectService(app);
      const p = svc.resolve(name);
      const s = svc.settingsState(p);
      if (!s.files.length) return io.out('This project has no agent settings files.');
      if (s.trusted) return io.out('The current settings content is already trusted.');
      for (const f of s.files) {
        io.out(paint(io, 'bold', `--- ${f}`));
        const text = readFileNoFollow(f, 1024 * 1024);
        io.out(untrusted(redact(text)));
        for (const finding of scanForInjection(text))
          io.out(paint(io, 'yellow', `  ! ${finding.rule} (line ${finding.line})`));
      }
      io.out(
        paint(
          io,
          'yellow',
          'These files can define hooks that run shell commands, permissions and MCP servers.',
        ),
      );
      io.out(
        'In STRICT mode untrusted settings are excluded from sessions (--setting-sources user).',
      );
      await requireConfirm(io, `Trust this exact content for project "${p.id}"?`, {
        assumeYes: opts.yes,
        sensitive: app.strict,
        typed: 'trust',
      });
      svc.trust(p, s.hash!);
      io.out('Trusted. Any later change to these files makes them untrusted again.');
    }),
  );

  yesOpt(
    project
      .command('remove <name>')
      .alias('rm')
      .description('Unregister a project. The project directory is never deleted.'),
  ).action(
    action(ctx, async (app, name: string, opts: { yes?: boolean }) => {
      const svc = new ProjectService(app);
      const p = svc.get(name);
      await requireConfirm(
        io,
        `Unregister project "${p.id}" (${p.path})? Files on disk are not touched.`,
        { assumeYes: opts.yes },
      );
      svc.remove(name);
      io.out(`Project "${name}" unregistered. ${p.path} was not modified.`);
    }),
  );
}
