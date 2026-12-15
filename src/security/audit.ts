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
import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import type { Database } from '../database/sqlite.js';
import type { Row } from '../database/db.js';
import { appendLine, readFileNoFollow, writeFileAtomic } from './fs-safe.js';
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

const RECORD_KEYS = ['data', 'event', 'hash', 'prev', 'seq', 'ts'];

/**
 * Keyed checkpoint of the chain head (seq + hash), rewritten with every record.
 * Deleting records from the end of BOTH the log file and the database leaves a
 * perfectly consistent shorter chain; the checkpoint is what reveals it.
 */
interface Checkpoint {
  seq: number;
  hash: string;
  mac: string;
}

export class AuditLog {
  constructor(
    private readonly db: Database,
    private readonly file: string,
    private readonly checkpointFile?: string,
    private readonly key?: () => Buffer,
  ) {}

  private mac(seq: number, hash: string): string {
    return createHmac('sha256', this.key!()).update(`audit-head:${seq}:${hash}`).digest('hex');
  }

  private writeCheckpoint(seq: number, hash: string): void {
    if (!this.checkpointFile || !this.key) return;
    const cp: Checkpoint = { seq, hash, mac: this.mac(seq, hash) };
    writeFileAtomic(this.checkpointFile, JSON.stringify(cp) + '\n');
  }

  private readCheckpoint(): Checkpoint | 'invalid' | null {
    if (!this.checkpointFile || !this.key || !existsSync(this.checkpointFile)) return null;
    try {
      const cp = JSON.parse(readFileNoFollow(this.checkpointFile, 4096)) as Checkpoint;
      if (typeof cp?.seq !== 'number' || typeof cp.hash !== 'string' || typeof cp.mac !== 'string')
        return 'invalid';
      const a = Buffer.from(cp.mac, 'utf8');
      const b = Buffer.from(this.mac(cp.seq, cp.hash), 'utf8');
      return a.length === b.length && timingSafeEqual(a, b) ? cp : 'invalid';
    } catch {
      return 'invalid';
    }
  }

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
      this.writeCheckpoint(rec.seq, rec.hash);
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

  /** Records from the JSONL file, in order. Malformed lines are reported, never thrown. */
  private readFile(problems: string[]): AuditRecord[] {
    const out: AuditRecord[] = [];
    if (!existsSync(this.file)) return out;
    const lines = readFileSync(this.file, 'utf8').split('\n').filter(Boolean);
    for (const [i, line] of lines.entries()) {
      let rec: unknown;
      try {
        rec = JSON.parse(line);
      } catch {
        problems.push(`line ${i + 1}: not valid JSON`);
        continue;
      }
      if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
        problems.push(`line ${i + 1}: not an audit record`);
        continue;
      }
      const keys = Object.keys(rec).sort();
      if (keys.join(',') !== RECORD_KEYS.join(','))
        problems.push(`line ${i + 1}: unexpected or missing fields (${keys.join(', ')})`);
      const r = rec as AuditRecord;
      if (
        typeof r.seq !== 'number' ||
        typeof r.hash !== 'string' ||
        typeof r.prev !== 'string' ||
        typeof r.event !== 'string' ||
        typeof r.ts !== 'string' ||
        !r.data ||
        typeof r.data !== 'object'
      ) {
        problems.push(`line ${i + 1}: malformed record`);
        continue;
      }
      out.push(r);
    }
    return out;
  }

  /**
   * Verify the JSONL chain, that every database row equals its log record, and
   * that the chain head matches the keyed checkpoint (detects tail truncation).
   */
  verify(): AuditVerification {
    const problems: string[] = [];
    const recs = this.readFile(problems);
    let prev = GENESIS;
    for (const [i, rec] of recs.entries()) {
      if (rec.seq !== i + 1)
        problems.push(`record ${i + 1}: sequence ${rec.seq}, expected ${i + 1}`);
      if (rec.prev !== prev) problems.push(`record ${i + 1}: chain broken (prev hash mismatch)`);
      const { hash, ...rest } = rec;
      if (
        hashRecord({
          seq: rest.seq,
          ts: rest.ts,
          event: rest.event,
          data: rest.data,
          prev: rest.prev,
        }) !== hash
      )
        problems.push(`record ${i + 1}: record hash mismatch (edited)`);
      prev = hash;
    }
    const count = recs.length;
    const lastHash = count ? recs[count - 1]!.hash : GENESIS;

    // The database mirror must agree row by row (what `security audit` displays).
    const rows = this.db
      .prepare('SELECT seq, ts, event, data_json, prev_hash, hash FROM audit_events ORDER BY seq')
      .all() as Row[];
    if (rows.length !== count)
      problems.push(`database has ${rows.length} audit records, log file has ${count}`);
    const bySeq = new Map(recs.map((r) => [r.seq, r]));
    let rowProblems = 0;
    for (const row of rows) {
      const r = bySeq.get(Number(row.seq));
      const same =
        r &&
        r.ts === String(row.ts) &&
        r.event === String(row.event) &&
        JSON.stringify(r.data) === String(row.data_json) &&
        r.prev === String(row.prev_hash) &&
        r.hash === String(row.hash);
      if (!same && rowProblems++ < 20)
        problems.push(`database record ${String(row.seq)} differs from the log file`);
    }

    const cp = this.readCheckpoint();
    if (cp === 'invalid') problems.push('audit checkpoint is invalid (edited or corrupted)');
    else if (cp && (cp.seq !== count || cp.hash !== lastHash))
      problems.push(
        `log ends at record ${count}, but the checkpoint says ${cp.seq}: records were removed or added`,
      );
    else if (!cp && count > 0 && this.checkpointFile) problems.push('audit checkpoint is missing');
    return { ok: problems.length === 0, count, problems };
  }

  /**
   * After a database restore, copy log records the restored database is missing
   * back into it, so the chain continues instead of forking.
   */
  resyncFromFile(): number {
    const problems: string[] = [];
    const recs = this.readFile(problems);
    const head = this.head();
    let added = 0;
    const ins = this.db.prepare(
      'INSERT OR IGNORE INTO audit_events (seq, ts, event, data_json, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)',
    );
    for (const r of recs) {
      if (r.seq <= head.seq) continue;
      ins.run(r.seq, r.ts, r.event, JSON.stringify(r.data), r.prev, r.hash);
      added++;
    }
    return added;
  }
}

export interface AuditVerification {
  ok: boolean;
  count: number;
  problems: string[];
}
