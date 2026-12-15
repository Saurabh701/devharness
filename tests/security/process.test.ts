import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { findOnPath, runCapture, validateExecutable } from '../../src/process/exec.js';
import { isSameProcess, processStartToken, signalVerified } from '../../src/process/pid.js';

let root: string;
beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'dh-proc-')));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

describe('executable validation', () => {
  it('rejects relative, missing, non-executable and world-writable binaries', () => {
    expect(() => validateExecutable('claude')).toThrow(/absolute/);
    expect(() => validateExecutable(join(root, 'missing'))).toThrow(/not found/);
    const f = join(root, 'bin');
    writeFileSync(f, '#!/bin/sh\n');
    chmodSync(f, 0o644);
    expect(() => validateExecutable(f)).toThrow();
    chmodSync(f, 0o777);
    expect(() => validateExecutable(f)).toThrow(/world-writable/);
    chmodSync(f, 0o755);
    expect(validateExecutable(f).realPath).toBe(f);
  });

  it('ignores relative PATH entries so a repository cannot shadow binaries', () => {
    const repo = join(root, 'repo');
    mkdirSync(repo);
    writeFileSync(join(repo, 'claude'), '#!/bin/sh\n');
    chmodSync(join(repo, 'claude'), 0o755);
    const cwd = process.cwd();
    process.chdir(repo);
    try {
      expect(findOnPath('claude', `.:${''}:relative/dir`)).toBeNull();
    } finally {
      process.chdir(cwd);
    }
    expect(findOnPath('../claude', '/usr/bin')).toBeNull();
  });
});

describe('argument handling', () => {
  it('passes hostile arguments literally, without a shell', async () => {
    const marker = join(root, 'pwned');
    const r = await runCapture('/bin/echo', [`$(touch ${marker})`, '; touch ' + marker, '`id`']);
    expect(r.stdout).toContain('$(touch');
    expect(existsSync(marker)).toBe(false);
  });
});

describe('PID ownership', () => {
  it('only signals a PID whose start token still matches', async () => {
    const child = spawn('/bin/sleep', ['30']);
    await new Promise((r) => child.once('spawn', r));
    const token = processStartToken(child.pid!)!;
    expect(token).toBeTruthy();
    expect(isSameProcess(child.pid!, 'Thu Jan  1 00:00:00 1970')).toBe(false);
    expect(signalVerified(child.pid!, 'wrong-token', 'SIGTERM')).toBe(false);
    expect(signalVerified(child.pid!, token, 'SIGTERM')).toBe(true);
    await new Promise((r) => child.once('exit', r));
    expect(isSameProcess(child.pid!, token)).toBe(false);
  });
});

describe('git config neutralisation', () => {
  it('blanks program-valued repo-local keys in both -z output formats, leaving global ones', async () => {
    const { neutralisingOverrides } = await import('../../src/worktrees/git.js');
    const alternating = [
      'global',
      'filter.lfs.process',
      'local',
      'filter.x.clean',
      'local',
      'diff.y.textconv',
      'local',
      'user.name',
      'worktree',
      'gpg.ssh.program',
      '',
    ].join('\0');
    expect(neutralisingOverrides(alternating)).toEqual([
      '-c',
      'filter.x.clean=',
      '-c',
      'diff.y.textconv=',
      '-c',
      'gpg.ssh.program=',
    ]);
    expect(neutralisingOverrides('local\tmerge.z.driver\0global\tfilter.lfs.smudge\0')).toEqual([
      '-c',
      'merge.z.driver=',
    ]);
  });
});
