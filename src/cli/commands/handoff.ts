import { readFileNoFollow } from '../../security/fs-safe.js';
import { sha256 } from '../../security/integrity.js';
import type { Command } from 'commander';
import { action, chooseAccount, json, openEditor, yesOpt, type CliContext } from '../shared.js';
import { paint, requireConfirm, table, untrusted, type IO } from '../io.js';
import type { App } from '../../app.js';
import {
  HandoffService,
  type Handoff,
  type HandoffInput,
  type HandoffReview,
} from '../../handoffs/service.js';
import { SessionService } from '../../sessions/service.js';
import type { Project } from '../../projects/service.js';
import { cancelled, securityBlocked } from '../../util/errors.js';
import { launch } from './session.js';

export interface HandoffFieldOpts {
  objective?: string;
  task?: string;
  completed?: string;
  tests?: string;
  testResults?: string;
  issues?: string;
  blockers?: string;
  pending?: string;
  next?: string;
  interactive?: boolean;
  edit?: boolean;
}

export function addHandoffFieldOptions(c: Command): Command {
  return c
    .option('--objective <text>', 'overall objective')
    .option('--task <text>', 'current task')
    .option('--completed <text>', 'completed work (default: recent commits)')
    .option('--tests <text>', 'tests executed (DevHarness never runs commands for you)')
    .option('--test-results <text>', 'test results')
    .option('--issues <text>', 'known issues')
    .option('--blockers <text>', 'blockers')
    .option('--pending <text>', 'pending work (default: from TASKS.md)')
    .option('--next <text>', 'recommended next steps')
    .option('-i, --interactive', 'prompt for fields not given as options')
    .option('-e, --edit', 'open the handoff in $EDITOR after creating it');
}

export async function handoffInputFrom(io: IO, o: HandoffFieldOpts): Promise<HandoffInput> {
  const input: HandoffInput = {
    objective: o.objective,
    task: o.task,
    completed: o.completed,
    tests: o.tests,
    testResults: o.testResults,
    issues: o.issues,
    blockers: o.blockers,
    pending: o.pending,
    next: o.next,
  };
  if (o.interactive && io.interactive) {
    const prompts: [keyof HandoffInput, string][] = [
      ['objective', 'Objective'],
      ['task', 'Current task'],
      ['tests', 'Tests executed'],
      ['testResults', 'Test results'],
      ['issues', 'Known issues'],
      ['blockers', 'Blockers'],
      ['next', 'Recommended next steps'],
    ];
    for (const [k, label] of prompts) {
      if (input[k]) continue;
      const v = await io.ask(`${label} (Enter to skip): `);
      if (v) (input as Record<string, unknown>)[k] = v;
    }
  }
  return input;
}

export async function printHandoffCreated(
  app: App,
  io: IO,
  p: Project,
  h: Handoff & { review: HandoffReview },
  o: HandoffFieldOpts,
): Promise<number> {
  io.out(`Created handoff ${h.id} for ${p.id}: ${h.path}`);
  printReviewFindings(io, h.review);
  if (o.edit) {
    await openEditor(app, h.path);
    io.out('Edited. The handoff is re-checked when it is applied.');
  }
  io.out(`Review:  devharness handoff show ${h.id} --project ${p.id}`);
  io.out(`Apply:   devharness handoff apply ${h.id} --project ${p.id} --account <account>`);
  return 0;
}

function printReviewFindings(io: IO, r: HandoffReview): void {
  if (r.edited) io.out(paint(io, 'dim', 'Note: this handoff was edited after it was created.'));
  if (r.missingSections.length)
    io.out(paint(io, 'yellow', `Missing sections: ${r.missingSections.join(', ')}`));
  for (const s of r.secrets)
    io.out(paint(io, 'red', `Possible secret (${s.pattern}) on line ${s.line}`));
  if (r.canaryHits.length)
    io.out(
      paint(
        io,
        'red',
        `Security canary marker found on line(s) ${r.canaryHits.map((h) => h.line).join(', ')}`,
      ),
    );
  for (const f of r.injection)
    io.out(
      paint(io, 'yellow', `Instruction-like content (${f.rule}) on line ${f.line}: ${f.excerpt}`),
    );
}

export function registerHandoff(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const handoff = program
    .command('handoff')
    .description('Create, review and apply structured cross-account handoffs');

  addHandoffFieldOptions(
    handoff
      .command('create')
      .description('Create a handoff from the current project state')
      .option('-p, --project <name>', 'project')
      .option('--from-account <id>', 'account the work was done with'),
  ).action(
    action(
      ctx,
      async (app, opts: HandoffFieldOpts & { project?: string; fromAccount?: string }) => {
        const svc = new SessionService(app);
        const p = svc.projects.resolve(opts.project);
        if (opts.fromAccount) svc.accounts.get(opts.fromAccount);
        const h = await new HandoffService(app).create(p, {
          ...(await handoffInputFrom(io, opts)),
          fromAccountId: opts.fromAccount ?? null,
        });
        return printHandoffCreated(app, io, p, h, opts);
      },
    ),
  );

  handoff
    .command('list')
    .alias('ls')
    .description('List handoffs for a project')
    .option('-p, --project <name>', 'project')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { project?: string; json?: boolean }) => {
        const p = new SessionService(app).projects.resolve(opts.project);
        const list = new HandoffService(app).list(p);
        if (opts.json) return json(io, list);
        if (!list.length) return io.out(`No handoffs for ${p.id}.`);
        io.out(
          table(
            list.map((h) => [
              h.id,
              h.createdAt.slice(0, 16),
              h.fromAccountId ?? '-',
              h.fromSessionId ?? '-',
              h.path,
            ]),
            ['ID', 'CREATED', 'FROM ACCOUNT', 'FROM SESSION', 'FILE'],
          ),
        );
      }),
    );

  handoff
    .command('show [ref]')
    .description('Show a handoff ("latest" by default) with its security review')
    .option('-p, --project <name>', 'project')
    .action(
      action(ctx, (app, ref: string | undefined, opts: { project?: string }) => {
        const p = new SessionService(app).projects.resolve(opts.project);
        const svc = new HandoffService(app);
        const r = svc.review(svc.get(p, ref ?? 'latest'));
        io.out(untrusted(r.text));
        io.out(paint(io, 'dim', `--- ${r.handoff.id} ${r.handoff.path}`));
        printReviewFindings(io, r);
      }),
    );

  handoff
    .command('edit [ref]')
    .description('Open a handoff in $EDITOR')
    .option('-p, --project <name>', 'project')
    .action(
      action(ctx, async (app, ref: string | undefined, opts: { project?: string }) => {
        const p = new SessionService(app).projects.resolve(opts.project);
        const h = new HandoffService(app).get(p, ref ?? 'latest');
        const code = await openEditor(app, h.path);
        app.audit.record('handoff.edit', { handoff: h.id, project: p.id });
        return code;
      }),
    );

  yesOpt(
    handoff
      .command('apply [ref]')
      .description(
        'Start a NEW native session (any account) primed with a handoff. The original session is untouched.',
      )
      .option('-p, --project <name>', 'project')
      .option('-a, --account <id>', 'account for the new session (prompted when omitted)')
      .option('-w, --worktree <name>', 'run inside a registered worktree')
      .option('--dry-run', 'review and show the launch plan without starting anything'),
  ).action(
    action(
      ctx,
      async (
        app,
        ref: string | undefined,
        opts: {
          project?: string;
          account?: string;
          worktree?: string;
          dryRun?: boolean;
          yes?: boolean;
        },
      ) => {
        const sessions = new SessionService(app);
        const p = sessions.projects.resolve(opts.project);
        const svc = new HandoffService(app);
        const h = svc.get(p, ref ?? 'latest');
        let review = svc.review(h);
        // Human review loop: show, optionally edit, re-check.
        for (;;) {
          io.out(untrusted(review.text));
          io.out(paint(io, 'dim', `--- end of handoff ${h.id} (${h.path})`));
          printReviewFindings(io, review);
          if (review.canaryHits.length) {
            app.events.record({
              severity: 'critical',
              type: 'canary.marker',
              summary: `Canary marker found in handoff ${h.id}.`,
              projectId: p.id,
              details: { key: `marker:handoff:${h.id}`, handoff: h.id },
            });
            throw securityBlocked(
              'This handoff contains a security canary marker and will not be applied.',
              'Run: devharness security events',
            );
          }
          if (review.secrets.length && app.strict)
            throw securityBlocked(
              'This handoff appears to contain secrets; STRICT mode will not hand it to an agent.',
              `Remove them with: devharness handoff edit ${h.id} --project ${p.id}`,
            );
          if (!io.interactive || opts.yes) break;
          const answer = (await io.ask('[a]pply, [e]dit, or [c]ancel? ')).toLowerCase();
          if (answer === 'e' || answer === 'edit') {
            await openEditor(app, h.path);
            review = svc.review(h);
            continue;
          }
          if (answer === 'a' || answer === 'apply') break;
          throw cancelled();
        }
        if (review.secrets.length)
          await requireConfirm(io, 'The handoff may contain secrets. Apply anyway?', {
            assumeYes: opts.yes,
          });
        if (review.injection.some((f) => f.severity !== 'low'))
          await requireConfirm(io, 'The handoff contains instruction-like content. Apply anyway?', {
            assumeYes: opts.yes,
            sensitive: app.strict,
            typed: 'apply',
          });
        const account = await chooseAccount(io, sessions.accounts, opts.account, p);
        app.audit.record('account.select', {
          account: account.id,
          scope: 'handoff',
          project: p.id,
        });
        return launch(
          app,
          io,
          sessions,
          {
            project: p,
            accountId: account.id,
            worktree: opts.worktree ?? null,
            context: true,
            handoff: { handoff: h, review, relPath: svc.relativePath(p, h) },
          },
          {
            ...opts,
            onPlanned: (plan) => {
              // The file must still be exactly what was reviewed: it lives in the
              // repository, so anything (another session, a sync tool) could
              // have changed it during the confirmations.
              const now = readFileNoFollow(h.path, 2 * 1024 * 1024);
              if (sha256(now) !== sha256(review.text))
                throw securityBlocked(
                  `Handoff ${h.id} changed after you reviewed it; not applied.`,
                  `Review it again: devharness handoff apply ${h.id} --project ${p.id}`,
                );
              svc.recordApplication(h, review, account.id, plan.id);
            },
          },
        );
      },
    ),
  );
}
