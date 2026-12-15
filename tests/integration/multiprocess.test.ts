// Runs the built CLI (dist/) as genuinely separate OS processes.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { spawn, execFile } from 'node:child_process';
import { join } from 'node:path';
import { sandbox, setBehavior, type Sandbox } from '../helpers.js';

const CLI = join(import.meta.dirname, '..', '..', 'dist', 'index.js');
let sb: Sandbox;

function cli(args: string[]): Promise<{ code: number; out: string; err: string }> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [CLI, ...args],
      { env: { ...sb.env, DEVHARNESS_HOME: sb.home } },
      (err, out, errOut) =>
        resolve({ code: err ? Number((err as { code?: number }).code ?? 1) : 0, out, err: errOut }),
    );
  });
}

beforeEach(async () => {
  sb = sandbox();
  expect((await cli(['init'])).code).toBe(0);
  await cli(['account', 'add', 'personal']);
  await cli(['account', 'add', 'secondary']);
});
afterEach(() => sb.cleanup());

describe('multiple DevHarness processes', () => {
  it('keeps the audit chain intact under concurrent writers', async () => {
    const repo = sb.repo('app');
    await cli(['project', 'add', repo]);
    const jobs = [];
    for (let i = 0; i < 12; i++)
      jobs.push(cli(['context', 'update', 'tasks', '--project', 'app', '-m', `task ${i}`]));
    const results = await Promise.all(jobs);
    expect(
      results.map((r) => r.code),
      results.map((r) => r.err).join('\n'),
    ).toEqual(Array(12).fill(0));
    const audit = await cli(['security', 'audit', '--json']);
    const v = JSON.parse(audit.out).verification;
    expect(v.problems).toEqual([]);
    expect(v.ok).toBe(true);
  });

  it('stops a session supervised by another process, which records the result', async () => {
    const repo = sb.repo('app');
    await cli(['project', 'add', repo]);
    setBehavior(sb.home, 'personal', { sleepMs: 30000 });
    const child = spawn(
      process.execPath,
      [CLI, 'session', 'start', '--project', 'app', '--account', 'personal', '--no-context'],
      {
        env: { ...sb.env, DEVHARNESS_HOME: sb.home },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    const exited = new Promise<number>((r) => child.once('exit', (c) => r(c ?? -1)));
    let id = '';
    for (let i = 0; i < 100 && !id; i++) {
      await new Promise((r) => setTimeout(r, 100));
      const list = JSON.parse((await cli(['session', 'list', '--json'])).out) as {
        id: string;
        status: string;
      }[];
      if (list[0]?.status === 'running') id = list[0].id;
    }
    expect(id).not.toBe('');
    const stop = await cli(['session', 'stop', id, '--yes']);
    expect(stop.code).toBe(0);
    await exited;
    const s = JSON.parse((await cli(['session', 'inspect', id, '--json'])).out);
    expect(s.status).toBe('stopped');
    expect(s.endedAt).toBeTruthy();
  });

  it('runs two sessions concurrently in separate supervisors', async () => {
    const repo = sb.repo('app');
    await cli(['project', 'add', repo]);
    setBehavior(sb.home, 'personal', { sleepMs: 1500 });
    setBehavior(sb.home, 'secondary', { sleepMs: 1500 });
    const t0 = Date.now();
    const [a, b] = await Promise.all([
      cli(['session', 'start', '--project', 'app', '--account', 'personal', '--no-context']),
      cli(['session', 'start', '--project', 'app', '--account', 'secondary', '--no-context']),
    ]);
    expect([a.code, b.code]).toEqual([0, 0]);
    expect(Date.now() - t0).toBeLessThan(2900 + 2000); // overlapped, not serialised
    const all = JSON.parse((await cli(['session', 'list', '--all', '--json'])).out) as {
      accountId: string;
      status: string;
    }[];
    expect(all.map((s) => s.accountId).sort()).toEqual(['personal', 'secondary']);
    expect(all.every((s) => s.status === 'exited')).toBe(true);
  });
});
