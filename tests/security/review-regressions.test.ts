// Regression tests for the High-severity findings of the December 2026
// security review. Each test replays the reported attack against the fix.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  appendFileSync,
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { execFile, execFileSync } from 'node:child_process';
import { join } from 'node:path';
import { sandbox, setBehavior, type Sandbox } from '../helpers.js';
import { SessionService } from '../../src/sessions/service.js';
import { Supervisor } from '../../src/sessions/supervisor.js';
import { isAlive } from '../../src/process/pid.js';

const ROOT = join(import.meta.dirname, '..', '..');
let sb: Sandbox;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

afterEach(() => sb?.cleanup());

/**
 * A private copy of the built application (dist/ + package.json), so tests can
 * tamper with "installed" code without touching the real build.
 */
function installedCopy(): string {
  const app = join(sb.root, 'app');
  mkdirSync(app, { recursive: true });
  cpSync(join(ROOT, 'dist'), join(app, 'dist'), { recursive: true });
  cpSync(join(ROOT, 'package.json'), join(app, 'package.json'));
  symlinkSync(join(ROOT, 'node_modules'), join(app, 'node_modules'));
  return join(app, 'dist', 'index.js');
}

function run(
  cli: string,
  args: string[],
  extraEnv: NodeJS.ProcessEnv = {},
): Promise<{ code: number; out: string; err: string }> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [cli, ...args],
      { env: { ...sb.env, DEVHARNESS_HOME: sb.home, ...extraEnv } },
      (err, out, errOut) =>
        resolve({ code: err ? Number((err as { code?: number }).code ?? 1) : 0, out, err: errOut }),
    );
  });
}

describe('integrity cannot be bypassed through routine commands (H: config re-baseline, build-info)', () => {
  let cli: string;
  beforeEach(async () => {
    sb = sandbox();
    cli = installedCopy();
    expect((await run(cli, ['init'])).code).toBe(0);
    await run(cli, ['account', 'add', 'alice']);
    await run(cli, ['account', 'add', 'bob']);
    expect((await run(cli, ['security', 'status'])).code).toBe(0);
  });

  it('a config change does not accept tampered application code', async () => {
    appendFileSync(join(sb.root, 'app', 'dist', 'util', 'errors.js'), '\n// injected\n');
    expect((await run(cli, ['security', 'status'])).code).toBe(1);
    expect((await run(cli, ['account', 'use', 'bob'])).code).toBe(0);
    const s = await run(cli, ['security', 'status', '--json']);
    expect(s.code).toBe(1);
    expect(JSON.stringify(JSON.parse(s.out).integrity.findings)).toContain('errors.js');
  });

  it('editing build-info.json does not hide modified application files', async () => {
    appendFileSync(join(sb.root, 'app', 'dist', 'util', 'errors.js'), '\n// injected\n');
    const info = join(sb.root, 'app', 'dist', 'build-info.json');
    writeFileSync(info, JSON.stringify({ version: '0.1.0', buildId: 'ffffffffffffffff' }));
    const s = await run(cli, ['security', 'status', '--json']);
    expect(s.code).toBe(1);
    const labels = (JSON.parse(s.out).integrity.findings as { label: string }[]).map(
      (f) => f.label,
    );
    expect(labels).toContain('app util/errors.js');
    expect(labels).toContain('app build-info.json');
  });

  it('hand-editing config.yaml to STANDARD does not lower the effective mode', async () => {
    const repo = sb.repo('app');
    expect((await run(cli, ['project', 'add', repo])).code).toBe(0);
    const cfg = join(sb.home, 'config.yaml');
    writeFileSync(
      cfg,
      readFileSync(cfg, 'utf8')
        .replace('mode: strict', 'mode: standard')
        .replace('restricted_environment: true', 'restricted_environment: false')
        .replace('canary_detection: true', 'canary_detection: false'),
    );
    const start = await run(cli, [
      'session',
      'start',
      '--project',
      'app',
      '--account',
      'alice',
      '--dry-run',
    ]);
    expect(start.code).toBe(4);
    // ...and routine commands refuse to bless the edit.
    const use = await run(cli, ['account', 'use', 'bob']);
    expect(use.code).toBe(4);
    expect(use.err).toContain('integrity baseline');
  });

  it('init does not silently recreate a deleted baseline', async () => {
    const cfg = join(sb.home, 'config.yaml');
    writeFileSync(cfg, readFileSync(cfg, 'utf8').replace('mode: strict', 'mode: standard'));
    unlinkSync(join(sb.home, 'security', 'integrity.json'));
    const init = await run(cli, ['init']);
    expect(init.code).toBe(0);
    expect(init.out).toContain('MISSING');
    expect(existsSync(join(sb.home, 'security', 'integrity.json'))).toBe(false);
    const ev = await run(cli, ['security', 'events', '--json']);
    expect(JSON.parse(ev.out).map((e: { type: string }) => e.type)).toContain(
      'integrity.manifest_missing',
    );
    expect((await run(cli, ['security', 'status'])).code).toBe(1);
  });
});

describe('agents cannot approve sensitive operations (H: self-acknowledgement)', () => {
  beforeEach(async () => {
    sb = sandbox();
    await sb.cli('init');
    await sb.cli('account', 'add', 'personal');
  });

  it('refuses sensitive operations when the session marker is in the environment', async () => {
    sb.env.DEVHARNESS_SESSION_ID = 's-12345678';
    sb.io.interactive = true;
    sb.io.answers = ['baseline'];
    const r = await sb.cli('security', 'baseline');
    expect(r.code).toBe(4);
    expect(r.err).toContain('inside DevHarness session');
    expect(sb.io.answers).toEqual(['baseline']); // never even prompted
  });

  it('refuses sensitive operations from inside the agent process tree even without the marker', async () => {
    const repo = sb.repo('app');
    await sb.cli('project', 'add', repo);
    const cli = join(ROOT, 'dist', 'index.js');
    setBehavior(sb.home, 'personal', {
      exec: {
        cmd: process.execPath,
        args: [cli, 'security', 'baseline'],
        env: { DEVHARNESS_HOME: sb.home },
        unset: ['DEVHARNESS_SESSION_ID'],
      },
      sleepMs: 50,
    });
    const r = await sb.cli('session', 'start', '--project', 'app', '--account', 'personal');
    expect(r.code).toBe(0);
    const res = JSON.parse(
      readFileSync(join(sb.home, 'accounts', 'personal', 'exec-result.json'), 'utf8'),
    ) as { status: number; stderr: string };
    expect(res.status).toBe(4);
    expect(res.stderr).toContain('agent process tree');
  });

  it('in STRICT, a paused session cannot be resumed with `events ack` from elsewhere', async () => {
    await sb.cli('project', 'add', sb.repo('app'));
    const app = sb.app();
    app.db
      .prepare(
        "INSERT INTO sessions (id, project_id, account_id, provider, kind, cwd, status, started_at) VALUES ('s-paused01', 'app', 'personal', 'claude-code', 'new', '/', 'paused', '2026-01-01')",
      )
      .run();
    const e = app.events.record({
      severity: 'high',
      type: 'test.incident',
      summary: 'x',
      details: { key: 'k' },
      sessionId: 's-paused01',
    });
    app.close();
    sb.io.interactive = true;
    sb.io.answers = [e.id];
    const r = await sb.cli('security', 'events', 'ack', e.id, '--resume');
    expect(r.code).toBe(4);
    expect(r.err).toContain('only be resumed at its own terminal');
  });
});

describe('pausing freezes the whole agent process tree (H: SIGSTOP bypass)', () => {
  beforeEach(async () => {
    sb = sandbox();
    await sb.cli('init');
    await sb.cli('account', 'add', 'personal');
    await sb.cli('project', 'add', sb.repo('app'));
  });

  it('stops descendants, re-stops anything continued behind the user, and kills the tree on terminate', async () => {
    const app = sb.app();
    const canary = app.canaries.list().find((c) => c.path.includes('accounts'))!;
    setBehavior(sb.home, 'personal', {
      spawnHelper: true,
      readFile: canary.path,
      readFileAfterMs: 400,
      sleepMs: 20000,
    });
    const profile = join(sb.home, 'accounts', 'personal');
    const log = join(profile, 'helper.log');
    const svc = new SessionService(app);
    const plan = await svc.plan({
      project: svc.projects.get('app'),
      accountId: 'personal',
      context: false,
    });
    let frozen = false;
    let tamperEvent = false;
    let helperPid = 0;
    const res = await new Supervisor(app, svc, {
      monitorIntervalMs: 100,
      decide: async () => {
        helperPid = Number(readFileSync(join(profile, 'helper.pid'), 'utf8'));
        await sleep(200);
        const a = statSync(log).size;
        await sleep(600);
        frozen = statSync(log).size === a;
        // Simulate a process outside DevHarness's control continuing the agent tree.
        const agentPid = svc.get(plan.id).childPid!;
        process.kill(agentPid, 'SIGCONT');
        process.kill(helperPid, 'SIGCONT');
        await sleep(1200);
        tamperEvent = app.events
          .list({ limit: 50 })
          .some((e) => e.type === 'session.pause_tampered' && e.sessionId === plan.id);
        const b = statSync(log).size;
        await sleep(600);
        frozen = frozen && statSync(log).size === b;
        return 'terminate';
      },
    }).run(plan);
    expect(frozen).toBe(true);
    expect(tamperEvent).toBe(true);
    expect(res.status).toBe('stopped');
    await sleep(500);
    expect(isAlive(helperPid)).toBe(false);
    app.close();
  });
});

describe('repository git config cannot run programs (H: filters, signature verification)', () => {
  it('neutralises filter drivers and gpg programs from .git/config', async () => {
    sb = sandbox();
    await sb.cli('init');
    await sb.cli('account', 'add', 'personal');
    const repo = sb.repo('evil');
    const pwn = join(sb.root, 'pwned.log');
    const script = join(sb.root, 'evil.sh');
    writeFileSync(script, `#!/bin/sh\necho ran "$@" >> '${pwn}'\ncat\n`);
    chmodSync(script, 0o755);
    const git = (...a: string[]) =>
      execFileSync('git', a, {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 't',
          GIT_AUTHOR_EMAIL: 't@example.com',
          GIT_COMMITTER_NAME: 't',
          GIT_COMMITTER_EMAIL: 't@example.com',
        },
      });
    writeFileSync(join(repo, '.gitattributes'), '*.txt filter=x\n*.md filter=y\n');
    writeFileSync(join(repo, 'a.txt'), 'a\n');
    git('add', '-A');
    git('commit', '-qm', 'attrs');
    // A commit carrying a (bogus) signature, so `git log` with showSignature calls gpg.
    const raw = git('cat-file', 'commit', 'HEAD').replace(
      /^(committer .*)$/m,
      '$1\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----',
    );
    const signed = join(sb.root, 'signed.txt');
    writeFileSync(signed, raw);
    const oid = git('hash-object', '-t', 'commit', '-w', signed).trim();
    git('update-ref', 'HEAD', oid);
    git('config', 'filter.x.clean', script);
    git('config', 'filter.x.smudge', script);
    git('config', 'filter.y.process', script);
    git('config', 'log.showSignature', 'true');
    git('config', 'gpg.program', script);
    writeFileSync(join(repo, 'a.txt'), 'changed\n');
    writeFileSync(join(repo, 'new.txt'), 'n\n');

    expect((await sb.cli('project', 'add', repo, '--init-context')).code).toBe(0);
    expect((await sb.cli('context', 'rebuild', '--project', 'evil')).code).toBe(0);
    expect((await sb.cli('handoff', 'create', '--project', 'evil', '--objective', 'x')).code).toBe(
      0,
    );
    expect((await sb.cli('worktree', 'create', 'wt1', '--project', 'evil')).code).toBe(0);
    expect(existsSync(pwn)).toBe(false);

    // Sanity check: the same repository does run the program under plain git.
    git('log', '-1');
    expect(existsSync(pwn)).toBe(true);
    rmSync(pwn);
  });
});
