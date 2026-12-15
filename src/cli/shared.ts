import type { Command } from 'commander';
import { App } from '../app.js';
import { paint, setSensitiveGuard, type IO } from './io.js';
import { DevHarnessError, ExitCode, usageError } from '../util/errors.js';
import { findOnPath, spawnChild, validateExecutable } from '../process/exec.js';
import { isAbsolute } from 'node:path';
import type { AccountService, AccountView } from '../accounts/service.js';
import type { Project } from '../projects/service.js';

export interface CliContext {
  io: IO;
  makeApp: () => App;
}

/** Wrap a command action: build the app, map errors to exit codes, close resources. */
export function action<A extends unknown[]>(
  ctx: CliContext,
  fn: (app: App, ...args: A) => Promise<number | void> | number | void,
  opts: { requireInit?: boolean } = {},
) {
  return async (...args: A): Promise<void> => {
    const app = ctx.makeApp();
    setSensitiveGuard(() => app.assertOutsideAgentSession());
    try {
      if (opts.requireInit !== false) app.requireInit();
      const code = await fn(app, ...args);
      if (typeof code === 'number' && code !== 0) process.exitCode = code;
    } catch (e) {
      reportError(ctx.io, e);
      process.exitCode = e instanceof DevHarnessError ? e.exitCode : ExitCode.GENERAL;
    } finally {
      setSensitiveGuard(undefined);
      app.close();
    }
  };
}

export function reportError(io: IO, e: unknown): void {
  if (e instanceof DevHarnessError) {
    io.err(paint(io, 'red', `error: ${e.message}`));
    if (e.hint) io.err(paint(io, 'dim', e.hint));
  } else {
    const msg = e instanceof Error ? e.message : String(e);
    io.err(paint(io, 'red', `error: ${msg}`));
    if (process.env.DEVHARNESS_DEBUG && e instanceof Error && e.stack) io.err(e.stack);
  }
}

export function json(io: IO, value: unknown): void {
  io.out(JSON.stringify(value, null, 2));
}

export const yesOpt = (c: Command) =>
  c.option(
    '-y, --yes',
    'confirm without prompting (not accepted for STRICT-mode sensitive operations)',
  );

/**
 * Account selection is always explicit. Without --account, an interactive
 * user is shown a suggestion and must confirm or type an account; a
 * non-interactive caller gets an error.
 */
export async function chooseAccount(
  io: IO,
  accounts: AccountService,
  explicit: string | undefined,
  project: Project | null,
): Promise<AccountView> {
  if (explicit) return accounts.get(explicit);
  const list = accounts.list();
  if (list.length === 0)
    throw usageError('No accounts registered.', 'Add one with: devharness account add <id>');
  if (!io.interactive)
    throw usageError(
      'No account chosen.',
      'Pass --account <id>. DevHarness never picks an account for you.',
    );
  const suggestion = accounts.suggest(project?.preferredAccount);
  io.out('Accounts:');
  for (const a of list)
    io.out(
      `  ${a.id.padEnd(16)} priority ${String(a.priority).padEnd(4)} ${a.enabled ? 'enabled' : 'disabled'}${a.isDefault ? '  (default)' : ''}`,
    );
  const prompt = suggestion
    ? `Account for this session [${suggestion.id}]: `
    : 'Account for this session: ';
  const answer = (await io.ask(prompt)).trim();
  const id = answer || suggestion?.id;
  if (!id) throw usageError('No account chosen.');
  return accounts.get(id);
}

/** Open a file in the user's editor ($VISUAL / $EDITOR), without a shell. */
export async function openEditor(app: App, file: string): Promise<number> {
  const spec = (app.env.VISUAL || app.env.EDITOR || 'vi').trim();
  const [cmd, ...rest] = spec.split(/\s+/);
  if (!cmd) throw usageError('No editor configured. Set $EDITOR.');
  const found = isAbsolute(cmd) ? cmd : findOnPath(cmd, app.env.PATH);
  if (!found) throw usageError(`Editor "${cmd}" not found on PATH.`);
  // Same checks as the agent binary: regular file, not world-writable, owned by you or root.
  const exe = validateExecutable(found).realPath;
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(app.env)) if (v !== undefined) env[k] = v;
  return new Promise((resolve) => {
    const c = spawnChild(exe, [...rest, file], { cwd: process.cwd(), env, stdio: 'inherit' });
    c.on('exit', (code) => resolve(code ?? 1));
    c.on('error', () => resolve(1));
  });
}

export function parseIntOpt(v: string, name: string): number {
  if (!/^\d+$/.test(v)) throw usageError(`${name} must be a positive integer.`);
  return Number(v);
}
