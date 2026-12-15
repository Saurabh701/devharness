import type { Command } from 'commander';
import { action, json, yesOpt, type CliContext } from '../shared.js';
import { paint, requireConfirm, table, untrusted } from '../io.js';
import { ProjectService } from '../../projects/service.js';
import { WorktreeService } from '../../worktrees/service.js';

export function registerWorktree(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const wt = program.command('worktree').description('Opt-in Git worktree isolation for sessions');

  wt.command('create <name>')
    .description(
      'Create a worktree on a new branch (default devharness/<name>); never overwrites branches',
    )
    .option('-p, --project <name>', 'project')
    .option('-b, --branch <branch>', 'branch name')
    .option('--base <ref>', 'start point for the new branch (default HEAD)')
    .option('--existing', 'check out an existing branch instead of creating one')
    .action(
      action(
        ctx,
        async (
          app,
          name: string,
          opts: { project?: string; branch?: string; base?: string; existing?: boolean },
        ) => {
          const p = new ProjectService(app).resolve(opts.project);
          const w = await new WorktreeService(app).create(p, {
            name,
            ...(opts.branch ? { branch: opts.branch } : {}),
            ...(opts.base ? { base: opts.base } : {}),
            existingBranch: !!opts.existing,
          });
          io.out(`Created worktree "${w.name}" on branch ${w.branch}`);
          io.out(`  Directory: ${w.path}`);
          if (w.uncommittedInMain)
            io.out(
              paint(
                io,
                'yellow',
                `  Note: ${w.uncommittedInMain} uncommitted change(s) in ${p.path} are NOT carried into the worktree.`,
              ),
            );
          io.out(
            `Start a session in it: devharness session start --project ${p.id} --worktree ${w.name} --account <account>`,
          );
        },
      ),
    );

  wt.command('list')
    .alias('ls')
    .description('List worktrees managed by DevHarness')
    .option('-p, --project <name>', 'project')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { project?: string; json?: boolean }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const list = new WorktreeService(app).list(p);
        if (opts.json) return json(io, list);
        if (!list.length) return io.out(`No worktrees for ${p.id}.`);
        io.out(
          table(
            list.map((w) => [w.name, w.branch, w.createdAt.slice(0, 16), w.path]),
            ['NAME', 'BRANCH', 'CREATED', 'DIRECTORY'],
          ),
        );
      }),
    );

  wt.command('inspect <name>')
    .description('Show worktree state (branch, HEAD, uncommitted changes, active sessions)')
    .option('-p, --project <name>', 'project')
    .option('--json', 'output JSON')
    .action(
      action(ctx, async (app, name: string, opts: { project?: string; json?: boolean }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const i = await new WorktreeService(app).inspect(p, name);
        if (opts.json) return json(io, i);
        io.out(
          table([
            ['Name', i.worktree.name],
            ['Directory', i.worktree.path + (i.present ? '' : ' (MISSING)')],
            ['Branch', i.branch ?? i.worktree.branch],
            ['HEAD', i.head?.slice(0, 12) ?? '-'],
            ['Base', i.worktree.baseRef ?? 'HEAD at creation'],
            ['Uncommitted', String(i.dirty.length)],
            ['Active sessions', i.activeSessions.join(', ') || 'none'],
          ]),
        );
      }),
    );

  yesOpt(
    wt
      .command('remove <name>')
      .alias('rm')
      .description(
        'Remove a worktree via `git worktree remove` (branch is kept; dirty worktrees need --force)',
      )
      .option('-p, --project <name>', 'project')
      .option('--force', 'remove even with uncommitted changes (asks for a typed confirmation)'),
  ).action(
    action(
      ctx,
      async (app, name: string, opts: { project?: string; force?: boolean; yes?: boolean }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const svc = new WorktreeService(app);
        const i = await svc.inspect(p, name);
        await requireConfirm(
          io,
          `Remove worktree "${name}" at ${i.worktree.path}? Branch ${i.worktree.branch} is kept.`,
          { assumeYes: opts.yes },
        );
        if (opts.force && (i.dirty.length || i.ignored.length)) {
          for (const f of i.ignored.slice(0, 10)) io.out(`  ignored: ${untrusted(f)}`);
          await requireConfirm(
            io,
            `${i.dirty.length} uncommitted change(s) and ${i.ignored.length} ignored file(s) will be LOST.`,
            { sensitive: true, typed: name },
          );
        }
        await svc.remove(p, name, !!opts.force);
        io.out(`Removed worktree "${name}". Branch ${i.worktree.branch} still exists.`);
      },
    ),
  );
}
