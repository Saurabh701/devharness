import { readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import type { Command } from 'commander';
import { action, json, yesOpt, type CliContext } from '../shared.js';
import { paint, requireConfirm, table, untrusted, type IO } from '../io.js';
import { SecurityService, type SecurityStatus } from '../../security/service.js';
import { SecurityModeSchema } from '../../config/schema.js';
import { writeFileAtomic } from '../../security/fs-safe.js';
import { notFound, securityBlocked, usageError } from '../../util/errors.js';
import type { SecurityEvent } from '../../security/events.js';

function summarizeFindings(s: SecurityStatus): string {
  const f = s.integrity.findings.map((x) => `${x.label}: ${x.problem}`);
  return f.slice(0, 3).join('; ') + (f.length > 3 ? `; and ${f.length - 3} more` : '');
}

function printStatus(io: IO, s: SecurityStatus): void {
  const ok = (b: boolean) => (b ? paint(io, 'green', 'ok') : paint(io, 'red', 'FAIL'));
  io.out(
    table([
      ['Mode', s.mode.toUpperCase()],
      [
        'Integrity',
        s.integrity.ok
          ? `${ok(true)} (${s.integrity.checked} files verified)` +
            (s.integrity.appChanged
              ? paint(
                  io,
                  'yellow',
                  ` (application updated ${s.integrity.appChanged.from} -> ${s.integrity.appChanged.to}; run: devharness security baseline)`,
                )
              : '')
          : `${ok(false)} ${summarizeFindings(s)}`,
      ],
      [
        'Canaries',
        `${s.canaries} planted` +
          (s.canaryFindings.some((f) => f.confidence === 'high')
            ? paint(
                io,
                'red',
                `, ${s.canaryFindings.filter((f) => f.confidence === 'high').length} finding(s)`,
              )
            : s.canaryFindings.length
              ? paint(io, 'yellow', ', possibly read (low confidence, access time)')
              : ', untouched'),
      ],
      [
        'Audit log',
        s.auditOk ? `${ok(true)} (${s.auditRecords} records, hash chain intact)` : ok(false),
      ],
      ['Database', s.database === 'ok' ? ok(true) : `${ok(false)} ${s.database}`],
      [
        'Permissions',
        s.permissions.length
          ? `${ok(false)} ${s.permissions.map((p) => `${p.path} ${p.problem}`).join('; ')}`
          : `${ok(true)} (owner-only)`,
      ],
      ['Open events', s.openEvents.length ? paint(io, 'red', String(s.openEvents.length)) : '0'],
    ]),
  );
}

function printEvent(io: IO, e: SecurityEvent): void {
  io.out(
    paint(
      io,
      'bold',
      `${e.id}  [${e.severity.toUpperCase()}]  ${e.type}${e.isTest ? '  (test)' : ''}`,
    ),
  );
  io.out(`  When:      ${e.ts}`);
  io.out(`  Summary:   ${untrusted(e.summary)}`);
  io.out(
    `  Project:   ${e.projectId ?? '-'}   Session: ${e.sessionId ?? '-'}   Account: ${e.accountId ?? '-'}`,
  );
  io.out(`  Status:    ${e.status}${e.resolution ? ` (${untrusted(e.resolution)})` : ''}`);
  if (e.evidenceDir) {
    let files: string[] = [];
    try {
      files = readdirSync(e.evidenceDir);
    } catch {
      /* ignore */
    }
    io.out(`  Evidence:  ${e.evidenceDir} (${files.join(', ') || 'empty'})`);
  }
  io.out(`  Details:   ${untrusted(JSON.stringify(e.details))}`);
  if (e.status === 'open') {
    io.out('  Investigation checklist:');
    if (e.type.startsWith('canary.marker'))
      io.out(
        "    - A protected file was read and its content reached the named transcript/file. Review that session's actions.",
      );
    if (e.type.startsWith('canary.') && !e.type.startsWith('canary.marker'))
      io.out(
        '    - A canary file changed. Check which processes had access (other sessions, sync tools, backups).',
      );
    if (e.type.startsWith('integrity'))
      io.out(
        '    - Compare the listed files with what you expect; config.yaml edits by hand also trigger this.',
      );
    io.out(
      '    - Consider signing the affected account out and in again: devharness account logout/login <id>',
    );
    io.out(`    - When satisfied: devharness security events ack ${e.id} [--resume|--terminate]`);
    io.out('    - Then, if the files are as intended: devharness security baseline');
  }
}

export function registerSecurity(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const sec = program
    .command('security')
    .description('Security status, verification, events, canaries and mode');

  sec
    .command('status')
    .description('Show security mode and the state of integrity, canaries, audit log and events')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { json?: boolean }) => {
        const s = new SecurityService(app).status();
        const highCanary = s.canaryFindings.some((f) => f.confidence === 'high');
        const healthy =
          s.integrity.ok &&
          s.auditOk &&
          s.openEvents.length === 0 &&
          !highCanary &&
          !s.permissions.length;
        if (opts.json) json(io, { ...s, healthy });
        else printStatus(io, s);
        return healthy ? 0 : 1;
      }),
    );

  sec
    .command('verify')
    .description(
      'Full sweep: integrity, canary files, canary markers in transcripts/context/handoffs, audit chain, database',
    )
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { json?: boolean }) => {
        const r = new SecurityService(app).verify();
        const highCanary = r.canaryFindings.some((f) => f.confidence === 'high');
        const clean =
          r.integrity.ok &&
          r.auditOk &&
          !highCanary &&
          !r.markerSightings.length &&
          r.database === 'ok' &&
          !r.permissions.length;
        if (opts.json) {
          json(io, { ...r, clean });
          return clean ? 0 : 1;
        }
        printStatus(io, r);
        for (const s of r.markerSightings)
          io.out(
            paint(
              io,
              'red',
              `Canary marker sighted in ${s.where} (lines ${s.hits.map((h) => h.line).join(', ')})`,
            ),
          );
        if (r.newEvents.length)
          io.out(
            paint(
              io,
              'red',
              `${r.newEvents.length} new security event(s). See: devharness security events`,
            ),
          );
        if (clean) io.out(paint(io, 'green', 'Verification passed.'));
        return clean ? 0 : 1;
      }),
    );

  sec
    .command('audit')
    .description('Verify the hash-chained audit log and show recent records')
    .option('-n, --limit <n>', 'records to show', '30')
    .option('--event <prefix>', 'filter by event name prefix')
    .option('--export <file>', 'export the full audit log (JSONL) to a file')
    .option('--json', 'output JSON')
    .action(
      action(
        ctx,
        (app, opts: { limit: string; event?: string; export?: string; json?: boolean }) => {
          const v = app.audit.verify();
          if (opts.export) {
            const target = resolve(opts.export);
            const all = app.audit.list(1_000_000).reverse();
            writeFileAtomic(target, all.map((r) => JSON.stringify(r)).join('\n') + '\n', {
              exclusive: true,
            });
            app.audit.record('audit.export', { target, records: all.length });
            io.out(`Exported ${all.length} records to ${target} (mode 0600).`);
            return v.ok ? 0 : 1;
          }
          const recs = app.audit.list(Number(opts.limit) || 30, opts.event);
          if (opts.json) return json(io, { verification: v, records: recs });
          io.out(
            v.ok
              ? paint(io, 'green', `Audit chain intact (${v.count} records).`)
              : paint(io, 'red', `Audit chain problems:\n  ${v.problems.join('\n  ')}`),
          );
          io.out(
            table(
              recs.map((r) => [
                String(r.seq),
                r.ts.slice(0, 19),
                r.event,
                JSON.stringify(r.data).slice(0, 100),
              ]),
              ['SEQ', 'TIME', 'EVENT', 'DATA'],
            ),
          );
          return v.ok ? 0 : 1;
        },
      ),
    );

  const events = sec
    .command('events')
    .description('List security events (open first); see subcommands show/ack')
    .option('--all', 'include acknowledged events')
    .option('--tests', 'include canary self-test events')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { all?: boolean; tests?: boolean; json?: boolean }) => {
        const list = app.events.list({ openOnly: !opts.all, includeTests: !!opts.tests });
        if (opts.json) return json(io, list);
        if (!list.length)
          return io.out(
            opts.all ? 'No security events.' : 'No open security events. Use --all to see history.',
          );
        io.out(
          table(
            list.map((e) => [
              e.id,
              e.ts.slice(0, 19),
              e.severity.toUpperCase(),
              e.status,
              e.type,
              e.projectId ?? '-',
              untrusted(e.summary.slice(0, 80)),
            ]),
            ['ID', 'TIME', 'SEVERITY', 'STATUS', 'TYPE', 'PROJECT', 'SUMMARY'],
          ),
        );
      }),
    );

  events
    .command('show <id>')
    .description('Show an event with its evidence and an investigation checklist')
    .action(
      action(ctx, (app, id: string) => {
        const e = app.events.get(id);
        if (!e) throw notFound(`Unknown event ${id}.`);
        printEvent(io, e);
      }),
    );

  yesOpt(
    events
      .command('ack <id>')
      .description(
        'Acknowledge an event after investigation (unblocks sessions; a paused session resumes or terminates)',
      )
      .option('--resume', 'resume the paused session (default)')
      .option('--terminate', 'terminate the paused session')
      .option('-m, --note <text>', 'resolution note'),
  ).action(
    action(
      ctx,
      async (
        app,
        id: string,
        opts: { resume?: boolean; terminate?: boolean; note?: string; yes?: boolean },
      ) => {
        const e = app.events.get(id);
        if (!e) throw notFound(`Unknown event ${id}.`);
        if (e.status !== 'open') return io.out(`Event ${id} is already acknowledged.`);
        if (opts.resume && opts.terminate)
          throw usageError('Choose --resume or --terminate, not both.');
        printEvent(io, e);
        const decision = opts.terminate ? 'terminate' : 'resume';
        // In STRICT a paused agent can only be resumed at its own terminal (typed
        // "resume"), never by a command an agent could run from elsewhere.
        if (decision === 'resume' && app.strict && e.sessionId) {
          const row = app.db
            .prepare('SELECT status FROM sessions WHERE id = ?')
            .get(e.sessionId) as { status?: string } | undefined;
          if (row?.status === 'paused')
            throw securityBlocked(
              `Session ${e.sessionId} is paused by this event. In STRICT mode it can only be resumed at its own terminal.`,
              `Type "resume" in that terminal, or terminate it from here: devharness security events ack ${id} --terminate`,
            );
        }
        await requireConfirm(io, `Acknowledge ${id}?`, {
          assumeYes: opts.yes,
          sensitive: app.strict,
          typed: id,
        });
        app.events.acknowledge(id, `${decision}${opts.note ? `: ${opts.note}` : ''}`);
        io.out(
          `Acknowledged ${id} (${decision}). Evidence is preserved${e.evidenceDir ? ` in ${e.evidenceDir}` : ''}.`,
        );
      },
    ),
  );

  yesOpt(
    sec
      .command('baseline')
      .description('Accept the current state of protected files and canaries as the new baseline'),
  ).action(
    action(ctx, async (app, opts: { yes?: boolean }) => {
      const r = app.verifyIntegrity();
      if (!r.ok)
        for (const f of r.findings)
          io.out(paint(io, 'yellow', `  ${f.label}: ${f.problem} (${f.path})`));
      await requireConfirm(io, 'Record the current files as trusted?', {
        assumeYes: opts.yes,
        sensitive: app.strict,
        typed: 'baseline',
      });
      new SecurityService(app).baseline();
      io.out('Baseline recorded.');
    }),
  );

  sec
    .command('mode [mode]')
    .description('Show or set the security mode (strict | standard)')
    .action(
      action(ctx, async (app, mode: string | undefined) => {
        if (!mode) return io.out(app.config.security.mode.toUpperCase());
        const parsed = SecurityModeSchema.safeParse(mode);
        if (!parsed.success) throw usageError('Mode must be "strict" or "standard".');
        if (parsed.data === app.config.security.mode)
          return io.out(`Already ${mode.toUpperCase()}.`);
        if (parsed.data === 'standard')
          await requireConfirm(
            io,
            'Switch to STANDARD mode? Confirmations, environment restriction and settings isolation become weaker.',
            { sensitive: true, typed: 'standard' },
          );
        app.updateConfig(
          (cfg) => {
            cfg.security.mode = parsed.data;
            if (parsed.data === 'strict') {
              cfg.security.restricted_environment = true;
              cfg.security.canary_detection = true;
            }
          },
          'security.mode',
          { mode: parsed.data },
        );
        if (parsed.data === 'strict') new SecurityService(app).ensureCanaries();
        io.out(`Security mode: ${parsed.data.toUpperCase()}`);
      }),
    );

  const canary = sec.command('canary').description('Canary (tripwire) management');
  canary
    .command('test')
    .description(
      'Self-test the detection pipeline with a throwaway canary (real canaries are untouched)',
    )
    .action(
      action(ctx, (app) => {
        const steps = new SecurityService(app).canaryTest();
        for (const s of steps)
          io.out(
            `${s.passed ? paint(io, 'green', 'pass') : paint(io, 'red', 'FAIL')}  ${s.name}  ${paint(io, 'dim', s.detail)}`,
          );
        const passed = steps.every((s) => s.passed);
        io.out(passed ? 'Canary detection is working.' : 'Canary self-test FAILED.');
        return passed ? 0 : 1;
      }),
    );
  canary
    .command('list')
    .description('List planted canaries (markers are not printed)')
    .action(
      action(ctx, (app) => {
        const findings = app.canaries.checkFiles();
        io.out(
          table(
            app.canaries
              .list()
              .map((c) => [
                c.id,
                findings.some((f) => f.canaryId === c.id) ? paint(io, 'red', 'CHANGED') : 'intact',
                c.path,
              ]),
            ['ID', 'STATE', 'PATH'],
          ),
        );
      }),
    );
}
