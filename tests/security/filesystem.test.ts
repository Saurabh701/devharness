import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
  statSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  appendLine,
  assertNoSymlinkEscape,
  ensurePrivateDir,
  readFileNoFollow,
  safeJoin,
  writeFileAtomic,
} from '../../src/security/fs-safe.js';

let root: string;
beforeEach(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), 'dh-fs-')));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

describe('path traversal', () => {
  it('rejects ../ segments, absolute paths and NUL bytes', () => {
    for (const bad of ['../x', 'a/../../x', '/etc/passwd', 'a\0b', '..'])
      expect(() => safeJoin(root, bad)).toThrow();
  });
  it('allows normal relative paths', () => {
    expect(safeJoin(root, 'a/b.md')).toBe(join(root, 'a', 'b.md'));
  });
});

describe('symlink attacks', () => {
  it('refuses to traverse a symlinked directory component', () => {
    const outside = join(root, 'outside');
    mkdirSync(outside);
    const base = join(root, 'base');
    mkdirSync(base);
    symlinkSync(outside, join(base, 'link'));
    expect(() => safeJoin(base, 'link/file.txt')).toThrow(/symlink/);
    expect(() => assertNoSymlinkEscape(base, join(base, 'link', 'x'))).toThrow();
  });

  it('refuses to write through a planted symlink', () => {
    const victim = join(root, 'victim.txt');
    writeFileSync(victim, 'original');
    const target = join(root, 'out.txt');
    symlinkSync(victim, target);
    expect(() => writeFileAtomic(target, 'pwned')).toThrow(/symlink/);
    expect(readFileSync(victim, 'utf8')).toBe('original');
  });

  it('refuses to read through a symlink', () => {
    writeFileSync(join(root, 'secret'), 's');
    symlinkSync(join(root, 'secret'), join(root, 'ctx.md'));
    expect(() => readFileNoFollow(join(root, 'ctx.md'))).toThrow(/symlink/);
  });

  it('refuses to append (audit log) through a symlink', () => {
    writeFileSync(join(root, 'victim'), '');
    symlinkSync(join(root, 'victim'), join(root, 'audit.jsonl'));
    expect(() => appendLine(join(root, 'audit.jsonl'), 'x')).toThrow();
  });

  it('refuses a symlinked private directory', () => {
    mkdirSync(join(root, 'real'));
    symlinkSync(join(root, 'real'), join(root, 'dir'));
    expect(() => ensurePrivateDir(join(root, 'dir'))).toThrow(/symlink/);
  });
});

describe('permissions and atomic writes', () => {
  it('creates owner-only files and directories, tightening loose ones', () => {
    const d = join(root, 'p');
    mkdirSync(d, { mode: 0o755 });
    chmodSync(d, 0o755);
    ensurePrivateDir(d);
    expect(statSync(d).mode & 0o777).toBe(0o700);
    writeFileAtomic(join(d, 'f'), 'x');
    expect(statSync(join(d, 'f')).mode & 0o777).toBe(0o600);
  });
  it('exclusive writes never overwrite', () => {
    writeFileAtomic(join(root, 'f'), 'one');
    expect(() => writeFileAtomic(join(root, 'f'), 'two', { exclusive: true })).toThrow(/exists/);
    expect(readFileSync(join(root, 'f'), 'utf8')).toBe('one');
  });
  it('leaves no temp files behind', () => {
    writeFileAtomic(join(root, 'g'), 'x');
    expect(existsSync(join(root, 'g'))).toBe(true);
    expect(readdirSync(root).filter((n) => n.endsWith('.tmp'))).toEqual([]);
  });
});
