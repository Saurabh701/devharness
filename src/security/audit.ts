/**
 * Append-only, hash-chained audit trail.
 *
 * Each record is written to logs/audit.jsonl (canonical, human-exportable) and
 * mirrored into the audit_events table. Every record carries the hash of the
 * previous record, so deleting or editing a line breaks the chain and is
 * reported by `devharness security audit`.
 *
 * Event data is passed through redactValue() before it is written. Callers
 * must still never pass secret values in the first place.
 */
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import type { Database } from '../database/sqlite.js';
import type { Row } from '../database/db.js';
import { appendLine } from './fs-safe.js';
import { redactValue } from './redact.js';
import { nowIso } from '../util/ids.js';

export const GENESIS = '0'.repeat(64);

export interface AuditRecord {
  seq: number;
  ts: string;
  event: string;
  data: Record<string, unknown>;
  prev: string;
  hash: string;
}

export function hashRecord(r: Omit<AuditRecord, 'hash'>): string {
  const canonical = JSON.stringify([r.seq, r.ts, r.event, r.data, r.prev]);
  return createHash('sha256').update(canonical).digest('hex');
}

export class AuditLog {
  constructor(
    private readonly db: Database,
    private readonly file: string,
  ) {}

  private head(): { seq: number; hash: string } {
    const row = this.db
      .prepare('SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1')
      .get() as Row | undefined;
    return row ? { seq: Number(row.seq), hash: String(row.hash) } : { seq: 0, hash: GENESIS };
  }

  /**
   * Append one record. The head lookup, the INSERT and the JSONL append all
   * happen under one IMMEDIATE transaction, i.e. while holding SQLite's write
   * lock, so concurrent DevHarness processes cannot fork the chain or write
   * the log file out of order.
   */
  record(event: string, data: Record<string, unknown> = {}): AuditRecord {
    // isTransaction exists from Node 22.16; treat undefined as "not in a transaction".
    const own = this.db.isTransaction !== true;
    if (own) this.db.exec('BEGIN IMMEDIATE');
    try {
      const head = this.head();
      const base = {
        seq: head.seq + 1,
        ts: nowIso(),
        event,
        data: redactValue(data) as Record<string, unknown>,
        prev: head.hash,
      };
      const rec: AuditRecord = { ...base, hash: hashRecord(base) };
      this.db
        .prepare(
          'INSERT INTO audit_events (seq, ts, event, data_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)',
        )
        .run(rec.seq, rec.ts, rec.event, JSON.stringify(rec.data), rec.prev, rec.hash);
      appendLine(this.file, JSON.stringify(rec));
      if (own) this.db.exec('COMMIT');
      return rec;
    } catch (e) {
      if (own) {
        try {
          this.db.exec('ROLLBACK');
        } catch {
          /* no transaction left to roll back */
        }
      }
      throw e;
    }
  }

  list(limit = 50, event?: string): AuditRecord[] {
    const rows = (
      event
        ? this.db
            .prepare('SELECT * FROM audit_events WHERE event LIKE ? ORDER BY seq DESC LIMIT ?')
            .all(`${event}%`, limit)
        : this.db.prepare('SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?').all(limit)
    ) as Row[];
    return rows.map((r) => ({
      seq: Number(r.seq),
      ts: String(r.ts),
      event: String(r.event),
      data: JSON.parse(String(r.data_json)) as Record<string, unknown>,
      prev: String(r.prev_hash),
      hash: String(r.hash),
    }));
  }

  /** Verify the JSONL chain and that the database mirror agrees with it. */
  verify(): AuditVerification {
    const problems: string[] = [];
    let count = 0;
    let prev = GENESIS;
    let lastHash = GENESIS;
    if (existsSync(this.file)) {
      const lines = readFileSync(this.file, 'utf8').split('\n').filter(Boolean);
      for (const [i, line] of lines.entries()) {
        let rec: AuditRecord;
        try {
          rec = JSON.parse(line) as AuditRecord;
        } catch {
          problems.push(`line ${i + 1}: not valid JSON`);
          continue;
        }
        count++;
        if (rec.seq !== count)
          problems.push(`line ${i + 1}: sequence ${rec.seq}, expected ${count}`);
        if (rec.prev !== prev) problems.push(`line ${i + 1}: chain broken (prev hash mismatch)`);
        const { hash, ...rest } = rec;
        if (hashRecord(rest) !== hash)
          problems.push(`line ${i + 1}: record hash mismatch (edited)`);
        prev = hash;
        lastHash = hash;
      }
    }
    const head = this.head();
    if (head.seq !== count)
      problems.push(`database has ${head.seq} audit records, log file has ${count}`);
    else if (head.hash !== lastHash) problems.push('database head hash differs from log file');
    return { ok: problems.length === 0, count, problems };
  }
}

export interface AuditVerification {
  ok: boolean;
  count: number;
  problems: string[];
}
