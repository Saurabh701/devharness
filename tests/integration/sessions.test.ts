import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox, setBehavior, type Sandbox } from '../helpers.js';
import { SessionService } from '../../src/sessions/service.js';
import { Supervisor } from '../../src/sessions/supervisor.js';

let sb: Sandbox;
let repo: string;

function runs(account: string) {
  const dir = join(sb.home, 'accounts', account, 'fake-runs');
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .sort()
    .map(
      (f) =>
        JSON.parse(readFileSync(join(dir, f), 'utf8')) as {
          args: string[];
          cwd: string;
          env: Record<string, string>;
          pid: number;
        },
    );
}

async function waitForStatus(svc: SessionService, id: string, status: string, ms = 5000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try {
      if (svc.get(id).status === status) return;
    } catch {
      /* row not inserted yet */
    }
    await new Promise((r) => setTimeout(r, 25));
  }
  throw new Error(`session ${id} never reached ${status}`);
}

beforeEach(async () => {
  sb = sandbox();
  sb.env.ANTHROPIC_API_KEY = 'sk-ant-' + 'api03-PARENT-ENV-SECRET-0000000000';
  sb.env.GITHUB_TOKEN = 'gh' + 'p_parentenvsecret000000000000000000000';
  await sb.cli('init');
  await sb.cli('account', 'add', 'personal');
  await sb.cli('account', 'add', 'secondary');
  repo = sb.repo('app');
  await sb.cli('project', 'add', repo, '--init-context');
});
afterEach(() => sb.cleanup());

describe('session lifecycle', () => {
  it('starts a native session with the chosen account profile and a restricted environment', async () => {
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'secondary');
    expect(r.code).toBe(0);
    expect(runs('personal')).toHaveLength(0);
    const [run] = runs('secondary');
    expect(run!.cwd).toBe(repo);
    expect(run!.env.CLAUDE_CONFIG_DIR).toBe(join(sb.home, 'accounts', 'secondary'));
    expect(run!.env.ANTHROPIC_API_KEY).toBeUndefined();
    expect(run!.env.GITHUB_TOKEN).toBeUndefined();
    expect(run!.args).toContain('--session-id');
    expect(run!.args).toContain('--append-system-prompt');
    expect(run!.args.at(-2)).toBe('--');
    expect(run!.args.at(-1)).toContain('.devharness');

    const [s] = JSON.parse((await sb.cli('session', 'list', '--all', '--json')).out);
    expect(s).toMatchObject({
      status: 'exited',
      exitCode: 0,
      accountId: 'secondary',
      projectId: 'app',
      branch: 'main',
      contextPrimed: true,
    });
    expect(s.nativeSessionId).toBe(run!.args[run!.args.indexOf('--session-id') + 1]);
    expect(existsSync(join(repo, '.devharness', 'sessions', `${s.id}.md`))).toBe(true);
  });

  it('never picks an account for a non-interactive caller', async () => {
    const r = await sb.cli('session', 'start', '--project', 'app');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/never picks an account/);
  });

  it('asks interactive users, suggesting (not choosing) a default', async () => {
    sb.io.interactive = true;
    sb.io.answers = ['secondary'];
    expect((await sb.cli('session', 'start', '--project', 'app')).code).toBe(0);
    expect(sb.io.text).toMatch(/Account for this session \[personal\]/);
    expect(runs('secondary')).toHaveLength(1);
  });

  it('records failures and exit codes', async () => {
    setBehavior(sb.home, 'personal', { exitCode: 3 });
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(r.code).toBe(1);
    const [s] = JSON.parse((await sb.cli('session', 'list', '--all', '--json')).out);
    expect(s).toMatchObject({ status: 'failed', exitCode: 3 });
  });

  it('reports usage limits but never switches accounts', async () => {
    setBehavior(sb.home, 'personal', { usageLimit: true });
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(r.out).toMatch(/usage-limit message/);
    expect(r.out).toMatch(/does not switch accounts automatically/);
    expect(runs('secondary')).toHaveLength(0);
    const [s] = JSON.parse((await sb.cli('session', 'list', '--all', '--json')).out);
    expect(s.usageLimitSeen).toBe(true);
  });

  it('runs concurrent sessions independently', async () => {
    setBehavior(sb.home, 'personal', { sleepMs: 1200 });
    setBehavior(sb.home, 'secondary', { sleepMs: 300, exitCode: 2 });
    const app = sb.app();
    const svc = new SessionService(app);
    const project = svc.projects.get('app');
    const p1 = await svc.plan({ project, accountId: 'personal', context: false });
    const p2 = await svc.plan({ project, accountId: 'secondary', context: false });
    const r1 = new Supervisor(app, svc).run(p1);
    const r2 = new Supervisor(app, svc).run(p2);
    await waitForStatus(svc, p1.id, 'running');
    await waitForStatus(svc, p2.id, 'running');
    expect(svc.list().map((s) => s.status)).toEqual(['running', 'running']);
    const second = await r2;
    expect(second.status).toBe('failed');
    expect(svc.get(p1.id).status).toBe('running');
    const first = await r1;
    expect(first.status).toBe('exited');
    expect(
      new Set(
        runs('personal')
          .concat(runs('secondary'))
          .map((r) => r.pid),
      ).size,
    ).toBe(2);
    app.close();
  });

  it('resumes only with the same account', async () => {
    await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    const [s] = JSON.parse((await sb.cli('session', 'list', '--all', '--json')).out);
    const cross = await sb.cli('session', 'resume', s.id, '--account', 'secondary');
    expect(cross.code).toBe(2);
    expect(cross.err).toMatch(/cannot be resumed across accounts/);
    expect(cross.err).toMatch(/handoff/);
    expect((await sb.cli('session', 'resume', s.id)).code).toBe(0);
    const last = runs('personal').at(-1)!;
    expect(last.args.slice(0, 2)).toEqual(['--resume', s.nativeSessionId]);
    const all = JSON.parse((await sb.cli('session', 'list', '--all', '--json')).out);
    expect(all.find((x: { kind: string }) => x.kind === 'resume').parentSessionId).toBe(s.id);
  });

  it('isolates untrusted project settings in strict mode', async () => {
    const { mkdirSync } = await import('node:fs');
    mkdirSync(join(repo, '.claude'));
    writeFileSync(join(repo, '.claude', 'settings.json'), '{"hooks":{}}');
    await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(runs('personal').at(-1)!.args.join(' ')).toContain('--setting-sources user');
  });

  it('stops a running session through its supervisor (signal forwarding)', async () => {
    setBehavior(sb.home, 'personal', { sleepMs: 20000 });
    const app = sb.app();
    const svc = new SessionService(app);
    const plan = await svc.plan({
      project: svc.projects.get('app'),
      accountId: 'personal',
      context: false,
    });
    const running = new Supervisor(app, svc).run(plan);
    await waitForStatus(svc, plan.id, 'running');
    const t0 = Date.now();
    const stop = await svc.stop(plan.id);
    const res = await running;
    expect(stop.signalled).toBe('supervisor');
    expect(res.status).toBe('stopped');
    expect(Date.now() - t0).toBeLessThan(6000);
    app.close();
  });

  it('marks sessions whose processes vanished as lost', async () => {
    await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    const app = sb.app();
    app.db
      .prepare(
        "UPDATE sessions SET status = 'running', supervisor_pid = 999999, child_pid = 999998",
      )
      .run();
    const [s] = new SessionService(app).list({ all: true });
    expect(s!.status).toBe('lost');
    app.close();
  });
});

describe('security enforcement around sessions', () => {
  it('pauses the agent when a canary marker appears in its transcript and requires a decision', async () => {
    const app = sb.app();
    const canary = app.canaries.list().find((c) => c.path.includes('accounts'))!;
    setBehavior(sb.home, 'personal', {
      readFile: canary.path,
      readFileAfterMs: 100,
      sleepMs: 15000,
    });
    const svc = new SessionService(app);
    const plan = await svc.plan({
      project: svc.projects.get('app'),
      accountId: 'personal',
      context: false,
    });
    let statusDuringDecision = '';
    const t0 = Date.now();
    const res = await new Supervisor(app, svc, {
      monitorIntervalMs: 100,
      decide: async () => {
        statusDuringDecision = svc.get(plan.id).status;
        return 'terminate';
      },
    }).run(plan);
    expect(statusDuringDecision).toBe('paused');
    expect(res.status).toBe('stopped');
    expect(Date.now() - t0).toBeLessThan(10000);
    const ev = res.events.find((e) => e.type === 'canary.marker')!;
    expect(ev).toMatchObject({
      severity: 'critical',
      sessionId: plan.id,
      projectId: 'app',
      accountId: 'personal',
    });
    expect(existsSync(ev.evidenceDir!)).toBe(true);
    expect(app.events.get(ev.id)!.status).toBe('acknowledged');
    app.close();
  });

  it('pauses on canary tampering and resumes after explicit approval', async () => {
    setBehavior(sb.home, 'personal', { sleepMs: 1500 });
    const app = sb.app();
    const canary = app.canaries.list()[0]!;
    const svc = new SessionService(app);
    const plan = await svc.plan({
      project: svc.projects.get('app'),
      accountId: 'personal',
      context: false,
    });
    setTimeout(() => writeFileSync(canary.path, 'tampered'), 300);
    const res = await new Supervisor(app, svc, {
      monitorIntervalMs: 100,
      decide: async () => 'resume',
    }).run(plan);
    expect(res.status).toBe('exited');
    expect(res.events.some((e) => e.type === 'canary.modified')).toBe(true);
    app.close();
  });

  it('STRICT mode blocks new sessions while a high-severity event is open', async () => {
    const app = sb.app();
    const e = app.events.record({
      severity: 'high',
      type: 'test.incident',
      summary: 'x',
      details: { key: 'k' },
    });
    app.close();
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(r.code).toBe(4);
    expect(r.err).toContain(e.id);
    sb.io.interactive = true;
    sb.io.answers = [e.id];
    expect((await sb.cli('security', 'events', 'ack', e.id)).code).toBe(0);
    sb.io.interactive = false;
    expect(
      (await sb.cli('session', 'start', '--project', 'app', '--account', 'personal')).code,
    ).toBe(0);
  });

  it('STRICT mode blocks sessions after out-of-band config tampering', async () => {
    writeFileSync(
      join(sb.home, 'config.yaml'),
      readFileSync(join(sb.home, 'config.yaml'), 'utf8') + '\n# tampered\n',
    );
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(r.code).toBe(4);
    expect(r.err).toMatch(/Integrity/);
  });

  it('refuses to prime a session with context containing secrets in STRICT mode', async () => {
    writeFileSync(join(repo, '.devharness', 'TASKS.md'), 'DB_PASSWORD=supersecretvalue1\n');
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(r.code).toBe(4);
    expect(
      (
        await sb.cli(
          'session',
          'start',
          '--project',
          'app',
          '--account',
          'personal',
          '--no-context',
        )
      ).code,
    ).toBe(0);
  });
});
