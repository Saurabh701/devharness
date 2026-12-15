import { describe, expect, it } from 'vitest';
import { render } from 'ink-testing-library';
import { Dashboard } from '../../src/tui/Dashboard.js';
import type { DashboardAction, DashboardData } from '../../src/tui/data.js';

const data: DashboardData = {
  home: '/home/u/.devharness',
  mode: 'strict',
  integrityOk: true,
  openEvents: 0,
  canaries: 2,
  accounts: [
    { id: 'personal', name: 'Personal', priority: 1, enabled: true, isDefault: true },
    { id: 'secondary', name: 'Secondary', priority: 2, enabled: true, isDefault: false },
  ],
  projects: [{ id: 'acme-api', path: '/code/acme-api', preferredAccount: null, current: true }],
  sessions: [
    {
      id: 's-1',
      projectId: 'acme-api',
      accountId: 'personal',
      status: 'running',
      branch: 'main',
      startedAt: '2026-01-01',
    },
  ],
  recent: [{ id: 's-0', projectId: 'acme-api', accountId: 'secondary', status: 'exited' }],
};

const tick = () => new Promise((r) => setTimeout(r, 30));

describe('dashboard', () => {
  it('renders all sections without color', () => {
    const { lastFrame } = render(
      <Dashboard data={data} color={false} onAction={() => undefined} />,
    );
    const f = lastFrame()!;
    for (const s of [
      'DEVHARNESS',
      'ACCOUNTS',
      'PROJECTS',
      'ACTIVE SESSIONS',
      'SECURITY',
      'SHORTCUTS',
      'STRICT',
      'Verified',
      'personal',
      'acme-api',
      's-1',
      'running',
    ])
      expect(f).toContain(s);
  });

  it('maps shortcuts to CLI actions', async () => {
    const actions: DashboardAction[] = [];
    const cases: [string, string[]][] = [
      // No account picked in the dashboard: `session start` will ask.
      ['n', ['session', 'start', '--project', 'acme-api']],
      ['r', ['session', 'resume', 's-0']],
      ['s', ['security', 'verify']],
      ['c', ['context', 'verify', '--project', 'acme-api']],
      ['w', ['worktree', 'list', '--project', 'acme-api']],
    ];
    for (const [key, args] of cases) {
      const ui = render(<Dashboard data={data} color={false} onAction={(a) => actions.push(a)} />);
      await tick();
      ui.stdin.write(key);
      await tick();
      expect(actions.at(-1)).toMatchObject({ type: 'cli', args });
      ui.unmount();
    }
    const ui = render(<Dashboard data={data} color={false} onAction={(a) => actions.push(a)} />);
    await tick();
    ui.stdin.write('q');
    await tick();
    expect(actions.at(-1)).toEqual({ type: 'quit' });
  });

  it('selects another account with the keyboard before starting a session', async () => {
    let action: DashboardAction | undefined;
    const ui = render(<Dashboard data={data} color={false} onAction={(a) => (action = a)} />);
    await tick();
    ui.stdin.write('\u001B[D'); // left: accounts pane
    await tick();
    ui.stdin.write('\u001B[B'); // down: secondary
    await tick();
    ui.stdin.write('n');
    await tick();
    expect(action).toMatchObject({
      args: ['session', 'start', '--project', 'acme-api', '--account', 'secondary'],
    });
  });
});

describe('dashboard resume scope', () => {
  it('only resumes sessions of the selected project', async () => {
    let action: DashboardAction | undefined;
    const other = {
      ...data,
      recent: [{ id: 's-9', projectId: 'other', accountId: 'personal', status: 'exited' }],
    };
    const ui = render(<Dashboard data={other} color={false} onAction={(a) => (action = a)} />);
    await tick();
    ui.stdin.write('r');
    await tick();
    expect(action).toBeUndefined();
    expect(ui.lastFrame()).toContain('No ended session to resume for the selected project');
  });
});
