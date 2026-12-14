#!/usr/bin/env node
/**
 * DevHarness entry point.
 */
import { runCli } from './cli/program.js';
import { App } from './app.js';
import { TerminalIO } from './cli/io.js';
import { reportError } from './cli/shared.js';
import { assertNotRoot } from './process/exec.js';

async function main(): Promise<void> {
  const io = new TerminalIO();
  try {
    assertNotRoot();
  } catch (e) {
    reportError(io, e);
    process.exitCode = 4;
    return;
  }
  const args = process.argv.slice(2);
  if (args.length === 0) {
    if (io.interactive) {
      const { runDashboard } = await import('./tui/run.js');
      try {
        await runDashboard(
          () => new App({ io }),
          io,
          (a) => runCli(a, { io }),
        );
      } catch (e) {
        reportError(io, e);
        process.exitCode = (e as { exitCode?: number }).exitCode ?? 1;
      }
      return;
    }
    await runCli(['--help'], { io });
    return;
  }
  await runCli(args, { io });
}

main().catch((e: unknown) => {
  reportError(new TerminalIO(), e);
  process.exitCode = 1;
});
