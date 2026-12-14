import { Command } from 'commander';
import { App, APP_VERSION } from '../app.js';
import { TerminalIO, type IO } from './io.js';
import type { CliContext } from './shared.js';
import type { AgentProvider } from '../providers/types.js';
import { registerSystem } from './commands/system.js';
import { registerAccount } from './commands/account.js';
import { registerProject } from './commands/project.js';
import { registerSession } from './commands/session.js';
import { registerContext } from './commands/context.js';
import { registerHandoff } from './commands/handoff.js';
import { registerWorktree } from './commands/worktree.js';
import { registerSecurity } from './commands/security.js';
import { ExitCode } from '../util/errors.js';

export interface ProgramOptions {
  io?: IO;
  home?: string;
  env?: NodeJS.ProcessEnv;
  provider?: AgentProvider;
}

export function createProgram(opts: ProgramOptions = {}): Command {
  const io = opts.io ?? new TerminalIO();
  const ctx: CliContext = {
    io,
    makeApp: () =>
      new App({
        io,
        ...(opts.home ? { home: opts.home } : {}),
        ...(opts.env ? { env: opts.env } : {}),
        ...(opts.provider ? { provider: opts.provider } : {}),
      }),
  };
  const program = new Command('devharness')
    .description(
      'Local-first control plane for AI coding accounts, projects, sessions and portable context.',
    )
    .version(APP_VERSION, '-V, --version')
    .showHelpAfterError('(run with --help for usage)')
    .configureOutput({
      writeOut: (s) => io.out(s.replace(/\n$/, '')),
      writeErr: (s) => io.err(s.replace(/\n$/, '')),
    })
    .exitOverride();
  program.addHelpText(
    'after',
    `
Exit codes: 0 ok, 1 error, 2 usage, 3 not found, 4 blocked by security policy,
            5 conflict, 6 missing dependency, 7 cancelled.
Data directory: $DEVHARNESS_HOME or ~/.devharness`,
  );
  registerSystem(program, ctx);
  registerAccount(program, ctx);
  registerProject(program, ctx);
  registerSession(program, ctx);
  registerContext(program, ctx);
  registerHandoff(program, ctx);
  registerWorktree(program, ctx);
  registerSecurity(program, ctx);
  // Subcommands share the override so `--help` and usage errors do not exit the process.
  const apply = (c: Command) => {
    c.exitOverride()
      .configureOutput(program.configureOutput())
      .showHelpAfterError('(run with --help for usage)');
    c.commands.forEach(apply);
  };
  program.commands.forEach(apply);
  return program;
}

/** Parse argv and set process.exitCode. Never calls process.exit directly. */
export async function runCli(argv: string[], opts: ProgramOptions = {}): Promise<void> {
  const program = createProgram(opts);
  try {
    await program.parseAsync(argv, { from: 'user' });
  } catch (e) {
    const err = e as { code?: string; exitCode?: number };
    if (
      err.code === 'commander.helpDisplayed' ||
      err.code === 'commander.version' ||
      err.code === 'commander.help'
    ) {
      process.exitCode = 0;
    } else if (typeof err.code === 'string' && err.code.startsWith('commander.')) {
      process.exitCode = ExitCode.USAGE;
    } else throw e;
  }
}
