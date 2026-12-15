import type { Command } from 'commander';
import { action, json, openEditor, type CliContext } from '../shared.js';
import { paint, untrusted } from '../io.js';
import { ContextService, parseDoc } from '../../context/service.js';
import { ProjectService } from '../../projects/service.js';
import { CONTEXT_DOCS, CONTEXT_DOC_NAMES } from '../../context/templates.js';
import { usageError } from '../../util/errors.js';

export function registerContext(program: Command, ctx: CliContext): void {
  const { io } = ctx;
  const context = program
    .command('context')
    .description('Portable project context (.devharness/*.md)');

  context
    .command('show [doc]')
    .description(`Show context documents (${CONTEXT_DOC_NAMES.join(', ')})`)
    .option('-p, --project <name>', 'project')
    .action(
      action(ctx, (app, doc: string | undefined, opts: { project?: string }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const svc = new ContextService(app);
        if (!svc.exists(p))
          return io.out(
            `No context for ${p.id}. Create it with: devharness context rebuild --project ${p.id}`,
          );
        const docs = doc ? [parseDoc(doc)] : CONTEXT_DOC_NAMES;
        for (const d of docs) {
          const text = svc.read(p, d);
          io.out(paint(io, 'bold', `==> ${CONTEXT_DOCS[d]}`));
          io.out(text === null ? '(missing)' : untrusted(text));
        }
      }),
    );

  context
    .command('update <doc>')
    .description('Append a dated entry (--append) or edit a context document in $EDITOR')
    .option('-p, --project <name>', 'project')
    .option('-m, --append <text>', 'append an entry (for decisions: first line is the title)')
    .action(
      action(ctx, async (app, doc: string, opts: { project?: string; append?: string }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const svc = new ContextService(app);
        const d = parseDoc(doc);
        if (opts.append !== undefined) {
          const f = svc.append(p, d, opts.append);
          io.out(`Appended to ${f}`);
          return 0;
        }
        if (!io.interactive)
          throw usageError('Pass --append <text>, or run interactively to open $EDITOR.');
        svc.init(p);
        const code = await openEditor(app, svc.file(p, d));
        svc.afterExternalEdit(p, d);
        return code;
      }),
    );

  context
    .command('rebuild')
    .description(
      'Create missing context files and refresh the generated repository snapshot (user text is preserved)',
    )
    .option('-p, --project <name>', 'project')
    .action(
      action(ctx, async (app, opts: { project?: string }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const r = await new ContextService(app).rebuild(p);
        io.out(
          r.created.length ? `Created: ${r.created.join(', ')}` : 'All context files present.',
        );
        io.out(`Refreshed the repository snapshot in ${p.path}/.devharness/CURRENT_STATE.md`);
      }),
    );

  context
    .command('verify')
    .description(
      'Check context files for structure, symlinks, secrets, canary markers and instruction-like content',
    )
    .option('-p, --project <name>', 'project')
    .option('--json', 'output JSON')
    .action(
      action(ctx, (app, opts: { project?: string; json?: boolean }) => {
        const p = new ProjectService(app).resolve(opts.project);
        const findings = new ContextService(app).verify(p);
        if (opts.json) {
          json(io, findings);
        } else if (!findings.length) {
          io.out(paint(io, 'green', `Context for ${p.id}: no findings.`));
        } else {
          for (const f of findings) {
            const tag =
              f.level === 'error'
                ? paint(io, 'red', 'error')
                : f.level === 'warning'
                  ? paint(io, 'yellow', 'warn ')
                  : paint(io, 'dim', 'info ');
            io.out(
              `${tag} ${untrusted(f.file)}: ${untrusted(f.message)}${f.injection ? `\n        ${f.injection.excerpt}` : ''}`,
            );
          }
        }
        return findings.some((f) => f.level === 'error') ? 1 : 0;
      }),
    );
}
