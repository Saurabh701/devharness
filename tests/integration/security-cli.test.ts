import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { appendFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox, type Sandbox } from '../helpers.js';

let sb: Sandbox;
beforeEach(async () => {
  sb = sandbox();
  await sb.cli('init');
});
afterEach(() => sb.cleanup());

describe('security commands', () => {
  it('status and verify are clean on a fresh install', async () => {
    expect((await sb.cli('security', 'status')).code).toBe(0);
    const v = await sb.cli('security', 'verify');
    expect(v.code).toBe(0);
    expect(v.out).toMatch(/Verification passed/);
  });

  it('canary self-test passes and does not create open events', async () => {
    const r = await sb.cli('security', 'canary', 'test');
    expect(r.code).toBe(0);
    expect(r.out.match(/pass/g)!.length).toBeGreaterThanOrEqual(5);
    expect(JSON.parse((await sb.cli('security', 'events', '--json')).out)).toEqual([]);
    expect(
      JSON.parse((await sb.cli('security', 'events', '--all', '--tests', '--json')).out)[0].type,
    ).toBe('canary.selftest');
  });

  it('detects canary tampering, preserves evidence, and baselines only on request', async () => {
    const app = sb.app();
    const c = app.canaries.list()[0]!;
    app.close();
    appendFileSync(c.path, 'x');
    const v = await sb.cli('security', 'verify', '--json');
    expect(v.code).toBe(1);
    const events = JSON.parse((await sb.cli('security', 'events', '--json')).out);
    const ev = events.find((e: { type: string }) => e.type === 'canary.modified');
    expect(ev.severity).toBe('high');
    expect(existsSync(ev.evidenceDir)).toBe(true);
    expect((await sb.cli('security', 'events', 'show', ev.id)).out).toMatch(
      /Investigation checklist/,
    );
    // still open after a second verify (no duplicates)
    await sb.cli('security', 'verify');
    expect(
      JSON.parse((await sb.cli('security', 'events', '--json')).out).filter(
        (e: { type: string }) => e.type === 'canary.modified',
      ),
    ).toHaveLength(1);
  });

  it('finds canary markers that leaked into project context', async () => {
    const repo = sb.repo('p');
    await sb.cli('project', 'add', repo, '--init-context');
    const app = sb.app();
    const marker = app.canaries.list()[1]!.marker;
    app.close();
    writeFileSync(join(repo, '.devharness', 'CURRENT_STATE.md'), `notes\n${marker}\n`);
    const r = await sb.cli('security', 'verify');
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/Canary marker sighted/);
  });

  it('audit verifies the chain and exports without overwriting', async () => {
    const r = await sb.cli('security', 'audit');
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/chain intact/);
    const target = join(sb.root, 'audit-export.jsonl');
    expect((await sb.cli('security', 'audit', '--export', target)).code).toBe(0);
    expect(existsSync(target)).toBe(true);
    expect((await sb.cli('security', 'audit', '--export', target)).code).toBe(5);
  });

  it('mode switching to STANDARD needs interactive typed confirmation; STRICT is the default', async () => {
    expect((await sb.cli('security', 'mode')).out).toBe('STRICT');
    expect((await sb.cli('security', 'mode', 'standard')).code).toBe(4);
    sb.io.interactive = true;
    sb.io.answers = ['standard'];
    expect((await sb.cli('security', 'mode', 'standard')).code).toBe(0);
    sb.io.interactive = false;
    expect((await sb.cli('security', 'mode')).out).toBe('STANDARD');
    expect((await sb.cli('security', 'mode', 'strict')).code).toBe(0);
    expect((await sb.cli('security', 'status')).code).toBe(0);
  });

  it('flags loose permissions on DevHarness directories', async () => {
    const { chmodSync } = await import('node:fs');
    chmodSync(join(sb.home, 'config.yaml'), 0o644);
    const s = JSON.parse((await sb.cli('security', 'status', '--json')).out);
    expect(s.permissions.length).toBeGreaterThan(0);
    expect((await sb.cli('security', 'status')).code).toBe(1);
  });

  it('rejects an invalid config file with a clear message', async () => {
    mkdirSync(join(sb.root, 'x'), { recursive: true });
    writeFileSync(
      join(sb.home, 'config.yaml'),
      'version: 1\npreferences:\n  auto_switch_on_usage_limit: true\n',
    );
    const r = await sb.cli('account', 'list');
    expect(r.code).toBe(2);
    expect(r.err).toMatch(/never switches accounts/);
  });
});
