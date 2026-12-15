/**
 * Security events and incident handling.
 *
 * An event is recorded with evidence preserved under security/evidence/<id>/.
 * Evidence is never deleted by DevHarness. High/critical events stay "open"
 * until the user explicitly acknowledges them; in STRICT mode open events
 * block new sessions for the affected project (or all projects when the event
 * is not attributable to one).
 */

import { join, basename } from 'node:path';
import type { Database } from '../database/sqlite.js';
import type { Row } from '../database/db.js';
import type { AuditLog } from './audit.js';
import { ensurePrivateDir, readBufferNoFollow, writeFileAtomic } from './fs-safe.js';
import { redact, redactValue } from './redact.js';
import { nowIso, shortId } from '../util/ids.js';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export interface SecurityEventInput {
  severity: Severity;
  type: string;
  summary: string;
  details?: Record<string, unknown>;
  projectId?: string | null;
  sessionId?: string | null;
  accountId?: string | null;
  isTest?: boolean;
  /** Files to copy into the evidence directory (regular files only). */
  evidenceFiles?: string[];
  /** Extra text evidence (redacted before writing). */
  evidenceText?: Record<string, string>;
}

export interface SecurityEvent {
  id: string;
  ts: string;
  severity: Severity;
  type: string;
  summary: string;
  details: Record<string, unknown>;
  projectId: string | null;
  sessionId: string | null;
  accountId: string | null;
  evidenceDir: string | null;
  status: 'open' | 'acknowledged';
  isTest: boolean;
  acknowledgedAt: string | null;
  resolution: string | null;
}

const toEvent = (r: Row): SecurityEvent => ({
  id: String(r.id),
  ts: String(r.ts),
  severity: String(r.severity) as Severity,
  type: String(r.type),
  summary: String(r.summary),
  details: JSON.parse(String(r.details_json)) as Record<string, unknown>,
  projectId: r.project_id === null ? null : String(r.project_id),
  sessionId: r.session_id === null ? null : String(r.session_id),
  accountId: r.account_id === null ? null : String(r.account_id),
  evidenceDir: r.evidence_dir === null ? null : String(r.evidence_dir),
  status: String(r.status) as 'open' | 'acknowledged',
  isTest: Number(r.is_test) === 1,
  acknowledgedAt: r.acknowledged_at === null ? null : String(r.acknowledged_at),
  resolution: r.resolution === null ? null : String(r.resolution),
});

export const isBlocking = (e: SecurityEvent) =>
  e.status === 'open' && !e.isTest && RANK[e.severity] >= RANK.high;

export class SecurityEvents {
  constructor(
    private readonly db: Database,
    private readonly audit: AuditLog,
    private readonly evidenceRoot: string,
  ) {}

  record(input: SecurityEventInput): SecurityEvent {
    const id = `se-${shortId(6)}`;
    const ts = nowIso();
    let evidenceDir: string | null = null;
    if (input.evidenceFiles?.length || input.evidenceText) {
      evidenceDir = join(this.evidenceRoot, id);
      ensurePrivateDir(evidenceDir);
      for (const f of input.evidenceFiles ?? []) {
        try {
          // Read through a no-follow descriptor: a symlink swapped in after
          // detection cannot redirect the copy to another file.
          const data = readBufferNoFollow(f, 10 * 1024 * 1024);
          writeFileAtomic(
            join(evidenceDir, `copy-${basename(f).replace(/[^a-zA-Z0-9._-]/g, '_')}`),
            data,
          );
        } catch {
          /* best effort; recorded below */
        }
      }
      for (const [name, text] of Object.entries(input.evidenceText ?? {})) {
        writeFileAtomic(join(evidenceDir, name.replace(/[^a-zA-Z0-9._-]/g, '_')), redact(text));
      }
    }
    const details = redactValue(input.details ?? {}) as Record<string, unknown>;
    const status = RANK[input.severity] >= RANK.medium ? 'open' : 'acknowledged';
    this.db
      .prepare(
        `INSERT INTO security_events (id, ts, severity, type, summary, details_json, project_id,
          session_id, account_id, evidence_dir, status, is_test, acknowledged_at, resolution)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        ts,
        input.severity,
        input.type,
        redact(input.summary),
        JSON.stringify(details),
        input.projectId ?? null,
        input.sessionId ?? null,
        input.accountId ?? null,
        evidenceDir,
        status,
        input.isTest ? 1 : 0,
        status === 'acknowledged' ? ts : null,
        status === 'acknowledged' ? 'informational' : null,
      );
    this.audit.record('security.event', {
      id,
      severity: input.severity,
      type: input.type,
      project: input.projectId ?? null,
      session: input.sessionId ?? null,
      test: !!input.isTest,
    });
    return this.get(id)!;
  }

  get(id: string): SecurityEvent | null {
    const r = this.db.prepare('SELECT * FROM security_events WHERE id = ?').get(id) as
      Row | undefined;
    return r ? toEvent(r) : null;
  }

  list(opts: { openOnly?: boolean; limit?: number; includeTests?: boolean } = {}): SecurityEvent[] {
    const where: string[] = [];
    if (opts.openOnly) where.push("status = 'open'");
    if (!opts.includeTests) where.push('is_test = 0');
    const sql = `SELECT * FROM security_events ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY ts DESC LIMIT ?`;
    return (this.db.prepare(sql).all(opts.limit ?? 100) as Row[]).map(toEvent);
  }

  /** Open events that block a new session for this project. */
  blockingFor(projectId: string): SecurityEvent[] {
    return this.list({ openOnly: true, limit: 1000 }).filter(
      // Critical events (e.g. a canary marker seen anywhere) block every project.
      (e) =>
        isBlocking(e) &&
        (e.projectId === null || e.projectId === projectId || e.severity === 'critical'),
    );
  }

  /** Has an event with this type and key ever been recorded (any status)? */
  hasAny(type: string, key: string): boolean {
    const r = this.db
      .prepare(
        "SELECT 1 FROM security_events WHERE type = ? AND json_extract(details_json, '$.key') = ? LIMIT 1",
      )
      .get(type, key);
    return !!r;
  }

  /** Has an equivalent open event already been raised? Prevents alert floods. */
  hasOpen(type: string, key: string): boolean {
    return this.list({ openOnly: true, limit: 1000, includeTests: true }).some(
      (e) => e.type === type && e.details.key === key,
    );
  }

  acknowledge(id: string, resolution: string): SecurityEvent | null {
    const e = this.get(id);
    if (!e) return null;
    this.db
      .prepare(
        "UPDATE security_events SET status = 'acknowledged', acknowledged_at = ?, resolution = ? WHERE id = ?",
      )
      .run(nowIso(), redact(resolution).slice(0, 500), id);
    this.audit.record('security.acknowledge', { id, resolution: redact(resolution).slice(0, 200) });
    return this.get(id);
  }
}
