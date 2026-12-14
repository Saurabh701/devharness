import { render } from 'ink';
import type { App } from '../app.js';
import type { IO } from '../cli/io.js';
import { Dashboard } from './Dashboard.js';
import { loadDashboard, type DashboardAction, type DashboardData } from './data.js';

/**
 * Dashboard loop: render a snapshot, wait for one action, run it through the
 * regular CLI (a fresh command tree each time), then render again.
 */
export async function runDashboard(
  makeApp: () => App,
  io: IO,
  runCli: (args: string[]) => Promise<void>,
): Promise<void> {
  for (;;) {
    let data: DashboardData;
    const app = makeApp();
    try {
      app.requireInit();
      data = loadDashboard(app);
    } finally {
      app.close();
    }
    let chosen: DashboardAction = { type: 'quit' };
    const inst = render(<Dashboard data={data} color={io.color} onAction={(a) => (chosen = a)} />, {
      exitOnCtrlC: true,
    });
    await inst.waitUntilExit();
    inst.cleanup();
    const action = chosen as DashboardAction;
    if (action.type === 'quit') return;
    if (action.type === 'cli') {
      io.out(`$ devharness ${action.args.join(' ')}`);
      await runCli(action.args);
      process.exitCode = 0;
      if (action.pause) await io.ask('\nPress Enter to return to the dashboard...');
    }
  }
}
