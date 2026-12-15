import { existsSync } from 'node:fs';
import type { Command } from 'commander';
import { action, chooseAccount, json, yesOpt, type CliContext } from '../shared.js';
import { paint, requireConfirm, table, untrusted, type IO } from '../io.js';
import type { App } from '../../app.js';
import {
  SessionService,
  ACTIVE,
  type LaunchPlan,
  type StartRequest,
} from '../../sessions/service.js';
import { Supervisor, type SessionResult } from '../../sessions/supervisor.js';
import { HandoffService } from '../../handoffs/service.js';
import { assertNotRoot } from '../../process/exec.js';
import { securityBlocked } from '../../util/errors.js';
import {
  addHandoffFieldOptions,
  handoffInputFrom,
  printHandoffCreated,
  type HandoffFieldOpts,
} from './handoff.js';

/** Show what is about to happen, apply STRICT-mode gates on context, and run. */
export async function launch(
  app: App,
  io: IO,
  svc: SessionService,
  req: StartRequest,
  opts: { dryRun?: boolean; yes?: boolean; onPlanned?: (plan: LaunchPlan) => void },
): Promise<number> {
  assertNotRoot();
  const plan = await svc.plan(req);
  await gateContext(app, io, plan, opts.yes);
  printPlan(io, plan);
  if (opts.dryRun) {
    io.out('');
    io.out(
      paint(
        io,
        'dim',
        'Dry run: nothing was started. Command that would run (environment not shown):',
      ),
    );
    io.out(JSON.stringify([plan.executable, ...plan.args]));
    return 0;
  }
  opts.onPlanned?.(plan);
  const result = await new Supervisor(app, svc).run(plan);
  printResult(io, plan, result);
  return result.status === 'failed' ? 1 : 0;
}

async function gateContext(app: App, io: IO, plan: LaunchPlan, yes?: boolean): Promise<void> {
  const serious = plan.contextFindings.filter((f) => f.level === 'error');
  const warn = plan.contextFindings.filter((f) => f.level === 'warning');
  if (!serious.length && !warn.length) return;
  io.out(paint(io, 'yellow', 'Context verification findings:'));
  for (const f of [...serious, ...warn])
    io.out(
      `  ${f.level === 'error' ? paint(io, 'red', 'error') : paint(io, 'yellow', 'warn ')} ${untrusted(f.file)}: ${untrusted(f.message)}`,
    );
  if (serious.length && app.strict)
    throw securityBlocked(
      'Context contains possible secrets or canary markers; STRICT mode will not hand it to an agent.',
      'Fix the files (devharness context verify) or start with --no-context.',
    );
  await requireConfirm(io, 'Start the session primed with this context anyway?', {
    assumeYes: yes,
    sensitive: app.strict,
    typed: 'yes',
  });
}

export function printPlan(io: IO, plan: LaunchPlan): void {
  for (const w of plan.warnings) io.err(paint(io, 'yellow', `warning: ${w}`));
  io.out(paint(io, 'bold', `Session ${plan.id} (${plan.kind})`));
  io.out(`  Project:   ${plan.project.id}`);
  io.out(`  Account:   ${plan.accountId}  (profile ${plan.profileDir})`);
  io.out(
    `  Directory: ${plan.cwd}${plan.worktree ? `  [worktree ${plan.worktree.name}, branch ${plan.worktree.branch}]` : ''}`,
  );
  io.out(`  Native id: ${plan.nativeSessionId}`);
  io.out(`  Context:   ${plan.contextPrimed ? 'primed (files referenced by path)' : 'not primed'}`);
  io.out(
    `  Settings:  ${plan.settings.files.length === 0 ? 'no project agent settings' : plan.isolateSettings ? 'project/local settings EXCLUDED (untrusted)' : plan.settings.trusted ? 'project settings trusted' : 'project settings not reviewed'}`,
  );
  io.out(`  Env:       ${plan.withheldEnv.length} variable(s) withheld from the agent`);
}

function printResult(io: IO, plan: LaunchPlan, r: SessionResult): void {
  io.out('');
  io.out(
    paint(io, 'bold', `Session ${r.id} ${r.status}`) +
      ` (exit ${r.exitCode ?? '-'}${r.signal ? `, ${r.signal}` : ''}, ${Math.round(r.durationMs / 1000)}s)`,
  );
  if (r.summaryPath) io.out(`  Summary: ${r.summaryPath}`);
  if (r.events.length)
    io.out(
      paint(
        io,
        'red',
        `  ${r.events.length} security event(s) recorded: devharness security events`,
      ),
    );
  if (r.usageLimitSeen) {
    io.out(
      paint(
        io,
        'yellow',
        `  The session appears to have ended on a usage-limit message for account "${plan.accountId}".`,
      ),
    );
    io.out(
      '  DevHarness does not switch accounts automatically. If you want to continue with another account:',
    );
    io.out(`    devharness session handoff ${r.id}`);
    io.out(`    devharness handoff apply latest --project ${plan.project.id} --account <account>`);
  }
  io.out(`  Resume (same account): devharness session resume ${r.id}`);
}

export function registerSession(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const session = program
    .command('session')
    .description('Start, track, resume and stop coding sessions');

  yesOpt(
    session
      .command('start')
      .description(
        'Start a new native Claude Code session for a project with an explicitly chosen account',
      )
      .option(
        '-p, --project <name>',
        'project (default: project containing cwd, then current project)',
      )
      .option(
        '-a, --account <id>',
        'account to use (prompted when omitted; never chosen automatically)',
      )
      .option('-w, --worktree <name>', 'run inside a registered Git worktree (opt-in isolation)')
      .option('--no-context', 'do not point the session at the project context files')
      .option('--dry-run', 'validate and show the launch plan without starting anything'),
  ).action(
    action(
      ctx,
      async (
        app,
        opts: {
          project?: string;
          account?: string;
          worktree?: string;
          context: boolean;
          dryRun?: boolean;
          yes?: boolean;
        },
      ) => {
        const svc = new SessionService(app);
        const project = svc.projects.resolve(opts.project);
        const account = await chooseAccount(io, svc.accounts, opts.account, project);
        app.audit.record('account.select', {
          account: account.id,
          scope: 'session',
          project: project.id,
        });
        const useContext = opts.context && app.config.preferences.shared_context;
        return launch(
          app,
          io,
          svc,
          { project, accountId: account.id, worktree: opts.worktree ?? null, context: useContext },
          opts,
        );
      },
    ),
  );

  session
    .command('list')
    .alias('ls')
    .description('List sessions (active by default)')
    .option('--all', 'include ended sessions')
    .option('-p, --project <name>', 'filter by project')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { all?: boolean; project?: string; json?: boolean }) => {
        const svc = new SessionService(app);
        const list = svc.list({
          all: opts.all,
          ...(opts.project ? { project: opts.project } : {}),
        });
        if (opts.json) return json(io, list);
        if (!list.length)
          return io.out(
            opts.all
              ? 'No sessions recorded.'
              : 'No active sessions. Use --all to include ended sessions.',
          );
        io.out(
          table(
            list.map((s) => [
              s.id,
              s.projectId,
              s.accountId,
              s.status + (svc.isOrphaned(s) ? ' (orphaned)' : ''),
              s.kind,
              s.branch ?? '-',
              s.childPid ? String(s.childPid) : '-',
              s.startedAt.slice(0, 16),
              s.cwd,
            ]),
            ['ID', 'PROJECT', 'ACCOUNT', 'STATUS', 'KIND', 'BRANCH', 'PID', 'STARTED', 'DIRECTORY'],
          ),
        );
      }),
    );

  session
    .command('inspect <id>')
    .description('Show full metadata for a session')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, id: string, opts: { json?: boolean }) => {
        const svc = new SessionService(app);
        const s = svc.get(id);
        const transcript = s.nativeSessionId
          ? app.provider.findTranscript(svc.accounts.dir(s.accountId), s.nativeSessionId)
          : null;
        if (opts.json) return json(io, { ...s, transcript, orphaned: svc.isOrphaned(s) });
        const rows: [string, string][] = [
          ['ID', s.id],
          [
            'Status',
            s.status + (svc.isOrphaned(s) ? ' (supervisor gone, agent still running)' : ''),
          ],
          [
            'Kind',
            s.kind +
              (s.parentSessionId ? ` of ${s.parentSessionId}` : '') +
              (s.handoffId ? ` from handoff ${s.handoffId}` : ''),
          ],
          ['Project', s.projectId],
          ['Account', s.accountId],
          ['Directory', s.cwd],
          ['Branch', s.branch ?? '-'],
          [
            'HEAD start/end',
            `${s.headStart?.slice(0, 12) ?? '-'} / ${s.headEnd?.slice(0, 12) ?? '-'}`,
          ],
          ['Native session', s.nativeSessionId ?? '-'],
          ['Transcript', transcript ?? 'not found'],
          ['Supervisor PID', String(s.supervisorPid ?? '-')],
          ['Agent PID', String(s.childPid ?? '-')],
          ['Started', s.startedAt],
          ['Ended', s.endedAt ?? '-'],
          ['Exit', `${s.exitCode ?? '-'}${s.signal ? ` (${s.signal})` : ''}`],
          ['Settings isolated', s.settingsIsolated ? 'yes' : 'no'],
          ['Context primed', s.contextPrimed ? 'yes' : 'no'],
          [
            'Usage limit seen',
            s.usageLimitSeen ? 'yes (reported only; no automatic switching)' : 'no',
          ],
          ['Executable', `${s.executable ?? '-'} ${s.executableVersion ?? ''}`],
        ];
        io.out(table(rows));
      }),
    );

  yesOpt(
    session
      .command('resume <id>')
      .description(
        'Resume a native session with the SAME account (documented --resume). Cross-account: use a handoff.',
      )
      .option('-a, --account <id>', 'must match the original account; any other account is refused')
      .option('--dry-run', 'validate and show the launch plan without starting anything'),
  ).action(
    action(
      ctx,
      async (app, id: string, opts: { account?: string; dryRun?: boolean; yes?: boolean }) => {
        const svc = new SessionService(app);
        const prev = svc.get(id);
        const accountId = opts.account ?? prev.accountId;
        svc.assertResumable(prev, accountId);
        const project = svc.projects.get(prev.projectId);
        io.out(`Resuming native session ${prev.nativeSessionId} with account "${accountId}".`);
        return launch(app, io, svc, { project, accountId, context: false, resumeOf: prev }, opts);
      },
    ),
  );

  yesOpt(
    session
      .command('stop <id>')
      .description('Stop a session safely (SIGTERM via its supervisor; verified PIDs only)')
      .option('--force', 'send SIGKILL to the agent if it does not stop'),
  ).action(
    action(ctx, async (app, id: string, opts: { force?: boolean; yes?: boolean }) => {
      const svc = new SessionService(app);
      const s = svc.get(id);
      if (!ACTIVE.includes(s.status)) return io.out(`Session ${id} is not active (${s.status}).`);
      await requireConfirm(
        io,
        `Stop session ${id} (${s.projectId}, ${s.accountId})? Unsaved agent work may be lost.`,
        { assumeYes: opts.yes },
      );
      const r = await svc.stop(id, !!opts.force);
      if (r.signalled === 'none') {
        io.err(
          'Could not signal the session: its processes are gone or no longer match the recorded identity.',
        );
        return 1;
      }
      io.out(
        r.stopped
          ? `Session ${id} stopped.`
          : `Stop requested (${r.signalled}); the agent has not exited yet. Retry with --force.`,
      );
      return r.stopped ? 0 : 1;
    }),
  );

  addHandoffFieldOptions(
    session
      .command('handoff <id>')
      .description(
        'Create a structured handoff from a session, for continuing in a new session (any account)',
      ),
  ).action(
    action(ctx, async (app, id: string, opts: HandoffFieldOpts) => {
      const svc = new SessionService(app);
      const s = svc.get(id);
      const project = svc.projects.get(s.projectId);
      const h = await new HandoffService(app).create(project, {
        ...(await handoffInputFrom(io, opts)),
        fromSessionId: s.id,
        fromAccountId: s.accountId,
        base: s.headStart,
        cwd: existsSync(s.cwd) ? s.cwd : project.path,
      });
      return printHandoffCreated(app, io, project, h, opts);
    }),
  );
}
