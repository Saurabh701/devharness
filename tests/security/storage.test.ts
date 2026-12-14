import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { appendFileSync, existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { sandbox, type Sandbox } from '../helpers.js';
import { initialize } from '../../src/cli/commands/system.js';
import { backupDatabase, openDatabase } from '../../src/database/db.js';

let sb: Sandbox;
beforeEach(() => {
  sb = sandbox();
  const app = sb.app();
  initialize(app);
  app.close();
});
afterEach(() => sb.cleanup());

describe('SQL injection', () => {
  it('stores hostile strings literally via bound parameters', () => {
    const app = sb.app();
    const evil = "x'); DROP TABLE projects; --";
    app.events.record({ severity: 'info', type: evil, summary: evil });
    app.audit.record(evil, { v: evil });
    const tables = app.db
      .prepare("SELECT name FROM sqlite_master WHERE type='table'")
      .all()
      .map((r) => (r as { name: string }).name);
    expect(tables).toContain('projects');
    expect(app.events.list({ limit: 5, includeTests: true })[0]?.type).toBe(evil);
    expect(app.audit.verify().ok).toBe(true);
    app.close();
  });

  it('rejects SQL-shaped identifiers at the CLI boundary', async () => {
    const r = await sb.cli('account', 'add', "a'; DROP TABLE accounts;--");
    expect(r.code).toBe(2);
  });
});

describe('audit log tamper evidence', () => {
  it('detects edited, deleted and injected records', () => {
    const app = sb.app();
    for (let i = 0; i < 5; i++) app.audit.record('test.event', { i });
    expect(app.audit.verify().ok).toBe(true);
    const file = app.paths.auditLog;
    const lines = readFileSync(file, 'utf8').split('\n').filter(Boolean);

    writeFileSync(
      file,
      lines.map((l, i) => (i === 2 ? l.replace('"i":1', '"i":99') : l)).join('\n') + '\n',
    );
    expect(app.audit.verify().problems.join()).toMatch(/hash mismatch/);

    writeFileSync(file, lines.filter((_, i) => i !== 3).join('\n') + '\n');
    expect(app.audit.verify().ok).toBe(false);

    writeFileSync(file, lines.join('\n') + '\n');
    appendFileSync(
      file,
      JSON.stringify({ seq: 99, ts: 'x', event: 'forged', data: {}, prev: 'x', hash: 'y' }) + '\n',
    );
    expect(app.audit.verify().ok).toBe(false);
    app.close();
  });

  it('never writes secret values into the audit trail', () => {
    const app = sb.app();
    app.audit.record('test', {
      note: 'token ' + 'sk-ant-' + 'api03-ABCDEFGHIJKLMNOPQRSTUV',
      password: 'hunter2',
    });
    const raw = readFileSync(app.paths.auditLog, 'utf8');
    expect(raw).not.toContain('ABCDEFGHIJKLMNOPQRSTUV');
    expect(raw).not.toContain('hunter2');
    app.close();
  });
});

describe('integrity verification', () => {
  it('detects out-of-band config edits and manifest tampering', () => {
    const app = sb.app();
    expect(app.verifyIntegrity().ok).toBe(true);
    appendFileSync(app.paths.config, '\n# edited by someone\n');
    const r = app.verifyIntegrity();
    expect(r.ok).toBe(false);
    expect(r.findings[0]).toMatchObject({ label: 'config.yaml', problem: 'modified' });

    app.rebaseline();
    const m = JSON.parse(readFileSync(app.paths.integrityManifest, 'utf8'));
    m.entries[0].sha256 = '0'.repeat(64);
    writeFileSync(app.paths.integrityManifest, JSON.stringify(m));
    const r2 = app.verifyIntegrity();
    expect(r2.manifestValid).toBe(false);
    app.close();
  });

  it('config changes made through DevHarness keep integrity valid', async () => {
    expect((await sb.cli('account', 'add', 'personal')).code).toBe(0);
    const app = sb.app();
    expect(app.verifyIntegrity().ok).toBe(true);
    app.close();
  });
});

describe('database corruption recovery', () => {
  it('preserves the corrupt file, restores the latest backup and records an event', () => {
    let app = sb.app();
    app.audit.record('before.backup', {});
    backupDatabase(app.db, app.paths.backups);
    const dbFile = app.paths.database;
    app.close();
    writeFileSync(dbFile, Buffer.alloc(8192, 0x41)); // garbage
    app = sb.app();
    expect(app.audit.list(100).some((r) => r.event === 'before.backup')).toBe(true);
    expect(app.dbRecovery?.restoredFrom).toBeTruthy();
    const corrupt = readdirSync(app.paths.data).filter((f) => f.includes('.corrupt-'));
    expect(corrupt.length).toBe(1);
    expect(app.events.list({ openOnly: true }).some((e) => e.type === 'database.corruption')).toBe(
      true,
    );
    app.close();
  });

  it('creates a fresh database when no backup exists', () => {
    const dir = join(sb.root, 'fresh');
    const file = join(sb.root, 'x.db');
    writeFileSync(file, 'not a database at all'.repeat(100));
    const r = openDatabase(file, dir);
    expect(r.recovered?.restoredFrom).toBeNull();
    expect(existsSync(r.recovered!.corruptCopy)).toBe(true);
    r.db.close();
  });
});
