/**
 * Ink dashboard. Pure presentation: it renders a DashboardData snapshot and
 * resolves to a DashboardAction. It never touches services directly.
 */
import { useState } from 'react';
import { Box, Text, useApp, useInput, useWindowSize } from 'ink';
import type { DashboardAction, DashboardData } from './data.js';

type Pane = 'accounts' | 'projects' | 'sessions';
const PANES: Pane[] = ['accounts', 'projects', 'sessions'];

export interface DashboardProps {
  data: DashboardData;
  color: boolean;
  onAction: (a: DashboardAction) => void;
}

const SHORTCUTS: [string, string][] = [
  ['N', 'New session (selected project; asks for the account unless you picked one)'],
  ['R', "Resume the selected project's most recent ended session (same account)"],
  ['I', 'Inspect selected active session'],
  ['A', 'Make selected account the default'],
  ['P', 'Priority: +/- on selected account'],
  ['C', 'Context verify (selected project)'],
  ['H', 'Create handoff (selected project)'],
  ['W', 'Worktrees (selected project)'],
  ['S', 'Security verify'],
  ['Tab/←→', 'Switch pane   ↑↓ select'],
  ['Q', 'Quit'],
];

function Section({
  title,
  focused,
  children,
  color,
}: {
  title: string;
  focused: boolean;
  children: React.ReactNode;
  color: boolean;
}) {
  return (
    <Box flexDirection="column" marginBottom={1}>
      <Text bold {...(color && focused ? { color: 'cyan' } : {})}>
        {focused ? '> ' : '  '}
        {title}
      </Text>
      <Text dimColor={color}>{'  ' + '-'.repeat(Math.max(10, title.length + 20))}</Text>
      {children}
    </Box>
  );
}

export function Dashboard({ data, color, onAction }: DashboardProps) {
  const { exit } = useApp();
  const { columns } = useWindowSize();
  const [pane, setPane] = useState<Pane>(data.projects.length ? 'projects' : 'accounts');
  const [sel, setSel] = useState<Record<Pane, number>>({
    accounts: Math.max(
      0,
      data.accounts.findIndex((a) => a.isDefault),
    ),
    projects: Math.max(
      0,
      data.projects.findIndex((p) => p.current),
    ),
    sessions: 0,
  });
  const [message, setMessage] = useState<string>('');
  // The account highlight starts on the default; it only counts as a choice
  // once the user has moved it. Otherwise `session start` asks interactively.
  const [accountChosen, setAccountChosen] = useState(false);

  const account = data.accounts[sel.accounts];
  const project = data.projects[sel.projects];
  const session = data.sessions[sel.sessions];

  const finish = (a: DashboardAction) => {
    onAction(a);
    exit();
  };
  const needProject = (fn: (p: string) => void) =>
    project
      ? fn(project.id)
      : setMessage('Register a project first: devharness project add <path>');

  useInput((input, key) => {
    const k = input.toLowerCase();
    if (key.tab || key.rightArrow) return setPane(PANES[(PANES.indexOf(pane) + 1) % PANES.length]!);
    if (key.leftArrow)
      return setPane(PANES[(PANES.indexOf(pane) + PANES.length - 1) % PANES.length]!);
    const len =
      pane === 'accounts'
        ? data.accounts.length
        : pane === 'projects'
          ? data.projects.length
          : data.sessions.length;
    if (key.upArrow || key.downArrow) {
      if (pane === 'accounts') setAccountChosen(true);
      return setSel({
        ...sel,
        [pane]: key.upArrow
          ? Math.max(0, sel[pane] - 1)
          : Math.min(Math.max(0, len - 1), sel[pane] + 1),
      });
    }
    if (pane === 'accounts' && account && (input === '+' || input === '-')) {
      const next = Math.min(999, Math.max(1, account.priority + (input === '+' ? -1 : 1)));
      return finish({
        type: 'cli',
        args: ['account', 'priority', account.id, String(next)],
        pause: false,
      });
    }
    switch (k) {
      case 'q':
        return finish({ type: 'quit' });
      case 'n':
        return needProject((p) => {
          if (!account) return setMessage('Add an account first: devharness account add <id>');
          finish({
            type: 'cli',
            args: [
              'session',
              'start',
              '--project',
              p,
              ...(accountChosen ? ['--account', account.id] : []),
            ],
            pause: true,
          });
        });
      case 'r': {
        const target = data.recent.find((s) => s.projectId === project?.id);
        if (!target) return setMessage('No ended session to resume for the selected project.');
        return finish({ type: 'cli', args: ['session', 'resume', target.id], pause: true });
      }
      case 'i':
        if (!session) return setMessage('No active session selected.');
        return finish({ type: 'cli', args: ['session', 'inspect', session.id], pause: true });
      case 'a':
        if (!account) return setMessage('No accounts.');
        return finish({ type: 'cli', args: ['account', 'use', account.id], pause: false });
      case 'p':
        setPane('accounts');
        return setMessage(
          'Select an account and press + (higher) or - (lower) to change its priority.',
        );
      case 'c':
        return needProject((p) =>
          finish({ type: 'cli', args: ['context', 'verify', '--project', p], pause: true }),
        );
      case 'h':
        return needProject((p) =>
          finish({
            type: 'cli',
            args: ['handoff', 'create', '--project', p, '--interactive'],
            pause: true,
          }),
        );
      case 'w':
        return needProject((p) =>
          finish({ type: 'cli', args: ['worktree', 'list', '--project', p], pause: true }),
        );
      case 's':
        return finish({ type: 'cli', args: ['security', 'verify'], pause: true });
      default:
        return undefined;
    }
  });

  const wide = columns >= 100;
  const mark = (on: boolean) => (on ? '›' : ' ');
  const state = (s: string) =>
    color ? (
      <Text color={s === 'running' ? 'green' : s === 'paused' ? 'red' : 'yellow'}>{s}</Text>
    ) : (
      <Text>{s}</Text>
    );

  const left = (
    <Box flexDirection="column" width={wide ? '50%' : '100%'}>
      <Section title="ACCOUNTS" focused={pane === 'accounts'} color={color}>
        {data.accounts.length === 0 ? (
          <Text>{'  '}(none) devharness account add &lt;id&gt;</Text>
        ) : null}
        {data.accounts.map((a, i) => (
          <Text key={a.id}>
            {mark(pane === 'accounts' && i === sel.accounts)} {a.id.padEnd(14)}{' '}
            {(a.enabled ? 'Enabled' : 'Disabled').padEnd(9)} p{String(a.priority).padEnd(4)}
            {a.isDefault ? ' default' : ''}
          </Text>
        ))}
      </Section>
      <Section title="PROJECTS" focused={pane === 'projects'} color={color}>
        {data.projects.length === 0 ? (
          <Text>{'  '}(none) devharness project add &lt;path&gt;</Text>
        ) : null}
        {data.projects.map((p, i) => (
          <Text key={p.id}>
            {mark(pane === 'projects' && i === sel.projects)} {p.id.padEnd(18)}{' '}
            {p.preferredAccount ? `[${p.preferredAccount}]` : ''}
            {p.current ? ' current' : ''}
          </Text>
        ))}
      </Section>
    </Box>
  );

  const right = (
    <Box flexDirection="column" width={wide ? '50%' : '100%'}>
      <Section title="ACTIVE SESSIONS" focused={pane === 'sessions'} color={color}>
        {data.sessions.length === 0 ? <Text>{'  '}(none)</Text> : null}
        {data.sessions.map((s, i) => (
          <Text key={s.id}>
            {mark(pane === 'sessions' && i === sel.sessions)} {s.id.padEnd(11)}{' '}
            {s.projectId.padEnd(12)} {s.accountId.padEnd(10)} {state(s.status)}
          </Text>
        ))}
      </Section>
      <Section title="SECURITY" focused={false} color={color}>
        <Text>
          {'  '}Mode: {data.mode.toUpperCase()}
        </Text>
        <Text>
          {'  '}Integrity:{' '}
          {data.integrityOk ? 'Verified' : color ? <Text color="red">MISMATCH</Text> : 'MISMATCH'}
        </Text>
        <Text>
          {'  '}Canaries: {data.canaries}
        </Text>
        <Text>
          {'  '}Events:{' '}
          {data.openEvents ? (
            color ? (
              <Text color="red">{data.openEvents} open</Text>
            ) : (
              `${data.openEvents} open`
            )
          ) : (
            'none open'
          )}
        </Text>
      </Section>
    </Box>
  );

  return (
    <Box flexDirection="column" paddingX={1}>
      <Text bold>DEVHARNESS</Text>
      <Text dimColor={color}>{data.home}</Text>
      <Box marginTop={1} flexDirection={wide ? 'row' : 'column'}>
        {left}
        {right}
      </Box>
      <Section title="SHORTCUTS" focused={false} color={color}>
        {SHORTCUTS.map(([k, d]) => (
          <Text key={k}>
            {'  '}
            {k.padEnd(7)} {d}
          </Text>
        ))}
      </Section>
      {message ? <Text {...(color ? { color: 'yellow' } : {})}>{message}</Text> : null}
      {data.error ? <Text {...(color ? { color: 'red' } : {})}>error: {data.error}</Text> : null}
    </Box>
  );
}
