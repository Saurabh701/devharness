/**
 * SQLite metadata store: schema migrations, integrity checks, backups and
 * corruption recovery. All queries elsewhere use prepared statements with
 * bound parameters; never string-built SQL.
 *
 * The database holds metadata only. It never stores credentials, tokens,
 * environment values or file contents.
 */
import {
  chmodSync,
  copyFileSync,
  existsSync,
  readdirSync,
  renameSync,
  statSync,
  unlinkSync,
} from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { loadSqlite, type Database } from './sqlite.js';
import { MIGRATIONS } from './migrations.js';
import { ensurePrivateDir, FILE_MODE } from '../security/fs-safe.js';
import { fileStamp, nowIso } from '../util/ids.js';

export interface OpenResult {
  db: Database;
  /** Set when the database was found corrupt and recovered. */
  recovered?: { corruptCopy: string; restoredFrom: string | null };
}

export type Row = Record<string, string | number | bigint | null | Uint8Array>;

function openRaw(file: string): Database {
  const { DatabaseSync } = loadSqlite();
  const db = new DatabaseSync(file);
  // Several DevHarness processes (one supervisor per session, plus CLI calls)
  // share this file: wait for locks instead of failing with SQLITE_BUSY.
  db.exec(
    'PRAGMA busy_timeout = 10000; PRAGMA foreign_keys = ON; PRAGMA journal_mode = DELETE; PRAGMA secure_delete = ON;',
  );
  return db;
}

export function quickCheck(db: Database): string {
  const row = db.prepare('PRAGMA quick_check').get() as Row | undefined;
  return String(row ? Object.values(row)[0] : 'no result');
}

/** SQLITE_CORRUPT (11) or SQLITE_NOTADB (26), by result code or message. */
function isCorruptionError(e: unknown): boolean {
  const code = Number((e as { errcode?: number }).errcode ?? -1) & 0xff;
  const msg = e instanceof Error ? e.message : String(e);
  return (
    code === 11 || code === 26 || /malformed|not a database|file is encrypted|corrupt/i.test(msg)
  );
}

/**
 * True when healthy, false when definitely corrupt. Any other failure
 * (permissions, a lock held too long, too many open files) is rethrown: such a
 * database must never be moved aside and replaced by an older copy.
 */
function isHealthy(file: string): boolean {
  let db: Database;
  try {
    db = openRaw(file);
  } catch (e) {
    if (isCorruptionError(e)) return false;
    throw e;
  }
  try {
    return quickCheck(db) === 'ok';
  } catch (e) {
    if (isCorruptionError(e)) return false;
    throw e;
  } finally {
    db.close();
  }
}

function isHealthyBackup(file: string): boolean {
  try {
    return isHealthy(file);
  } catch {
    return false;
  }
}

export function migrate(db: Database): number {
  db.exec(
    'CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)',
  );
  const row = db
    .prepare('SELECT COALESCE(MAX(version), 0) AS v FROM schema_migrations')
    .get() as Row;
  let current = Number(row.v);
  for (const m of MIGRATIONS) {
    if (m.version <= current) continue;
    db.exec('BEGIN');
    try {
      db.exec(m.sql);
      db.prepare('INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)').run(
        m.version,
        nowIso(),
      );
      db.exec('COMMIT');
      current = m.version;
    } catch (e) {
      db.exec('ROLLBACK');
      throw e;
    }
  }
  return current;
}

export function latestBackup(backupDir: string): string | null {
  if (!existsSync(backupDir)) return null;
  const files = readdirSync(backupDir)
    .filter((f) => f.endsWith('.db'))
    .map((f) => join(backupDir, f))
    .sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  return files[0] ?? null;
}

/**
 * Open the database. If it fails its integrity check, the corrupt file is
 * preserved (never deleted) and the newest healthy backup is restored, or a
 * fresh database is created when no backup exists.
 */
export function openDatabase(file: string, backupDir: string): OpenResult {
  ensurePrivateDir(backupDir);
  let recovered: OpenResult['recovered'];
  if (existsSync(file) && !isHealthy(file)) {
    const corruptCopy = `${file}.corrupt-${fileStamp()}`;
    renameSync(file, corruptCopy);
    for (const suffix of ['-journal', '-wal', '-shm']) {
      if (existsSync(file + suffix)) renameSync(file + suffix, corruptCopy + suffix);
    }
    let restoredFrom: string | null = null;
    const backup = latestBackup(backupDir);
    if (backup && isHealthyBackup(backup)) {
      copyFileSync(backup, file);
      restoredFrom = backup;
    }
    recovered = { corruptCopy, restoredFrom };
  }
  const db = openRaw(file);
  chmodSync(file, FILE_MODE);
  migrate(db);
  return recovered ? { db, recovered } : { db };
}

/** Consistent online backup using VACUUM INTO. Keeps the newest `keep` copies. */
export function backupDatabase(db: Database, backupDir: string, keep = 10): string {
  ensurePrivateDir(backupDir);
  const target = join(
    backupDir,
    `devharness-${fileStamp()}-${process.pid}-${randomBytes(3).toString('hex')}.db`,
  );
  db.prepare('VACUUM INTO ?').run(target);
  chmodSync(target, FILE_MODE);
  const files = readdirSync(backupDir)
    .filter((f) => f.endsWith('.db'))
    .map((f) => join(backupDir, f))
    .sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
  // Backups are routine copies, not incident evidence; rotating them is safe.
  for (const old of files.slice(keep)) {
    try {
      unlinkSync(old);
    } catch {
      /* ignore */
    }
  }
  return target;
}
