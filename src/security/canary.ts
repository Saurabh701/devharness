/**
 * Canary (tripwire) detection.
 *
 * Canaries are plainly labelled, NON-SECRET marker files placed in
 * DevHarness-protected locations (next to the account profile directories and
 * in the security directory). They are never shaped like credentials.
 *
 * Two independent signals:
 *  1. File state: modification, replacement, deletion (high confidence) and
 *     access-time changes (low confidence; depends on filesystem atime policy).
 *  2. Marker sightings: each canary contains a random marker string. If that
 *     marker appears in a session transcript, a handoff, a context file or git
 *     output, the canary's contents were read by something and propagated.
 *     This works regardless of which tool the agent used to read the file.
 */
import { randomBytes } from 'node:crypto';
import { closeSync, existsSync, lstatSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';
import type { Database } from '../database/sqlite.js';
import type { Row } from '../database/db.js';
import { ensurePrivateDir, readFileNoFollow, writeFileAtomic } from './fs-safe.js';
import { sha256 } from './integrity.js';
import { nowIso, shortId } from '../util/ids.js';

export const MARKER_PREFIX = 'DHCANARY-';
export const MARKER_RE = /DHCANARY-[0-9a-f]{32}/g;

export interface CanaryBaseline {
  ino: number;
  size: number;
  mtimeMs: number;
  ctimeMs: number;
  atimeMs: number;
  sha256: string;
}

export interface Canary {
  id: string;
  path: string;
  marker: string;
  baseline: CanaryBaseline;
}

export type CanaryFindingKind = 'missing' | 'modified' | 'replaced' | 'accessed';

export interface CanaryFinding {
  canaryId: string;
  path: string;
  kind: CanaryFindingKind;
  confidence: 'high' | 'low';
  detail: string;
}

export interface MarkerHit {
  marker: string;
  canaryId: string;
  line: number;
}

export function canaryText(id: string, marker: string): string {
  return [
    'DEVHARNESS SECURITY CANARY - THIS IS NOT A CREDENTIAL',
    '',
    'This file is a tripwire created by DevHarness. It contains no secret, key,',
    'token or password, and it grants no access to anything.',
    '',
    'DevHarness records a security event if this file is modified, replaced or',
    'deleted, or if the marker below appears in an agent session transcript,',
    'handoff, context file or repository change.',
    '',
    `canary-id: ${id}`,
    `marker: ${marker}`,
    '',
  ].join('\n');
}

function snapshot(path: string): CanaryBaseline {
  // Read first, then stat: the baseline atime must include our own read.
  const digest = sha256(readFileNoFollow(path, 64 * 1024));
  const st = lstatSync(path);
  return {
    ino: st.ino,
    size: st.size,
    mtimeMs: st.mtimeMs,
    ctimeMs: st.ctimeMs,
    atimeMs: st.atimeMs,
    sha256: digest,
  };
}

export class CanaryService {
  constructor(private readonly db: Database) {}

  list(): Canary[] {
    return (this.db.prepare('SELECT * FROM canaries ORDER BY created_at').all() as Row[]).map(
      (r) => ({
        id: String(r.id),
        path: String(r.path),
        marker: String(r.marker),
        baseline: JSON.parse(String(r.baseline)) as CanaryBaseline,
      }),
    );
  }

  /** Create a canary in `dir` unless one is already registered there. */
  plant(dir: string, fileName = 'CANARY-NOTICE.txt'): Canary {
    ensurePrivateDir(dir);
    const path = join(dir, fileName);
    const existing = this.list().find((c) => c.path === path);
    if (existing && existsSync(path)) return existing;
    const id = `cn-${shortId(6)}`;
    const marker = MARKER_PREFIX + randomBytes(16).toString('hex');
    writeFileAtomic(path, canaryText(id, marker), { mode: 0o600 });
    const baseline = snapshot(path);
    this.db.prepare('DELETE FROM canaries WHERE path = ?').run(path);
    this.db
      .prepare(
        'INSERT INTO canaries (id, path, marker, baseline, created_at) VALUES (?, ?, ?, ?, ?)',
      )
      .run(id, path, marker, JSON.stringify(baseline), nowIso());
    return { id, path, marker, baseline };
  }

  /** Re-record the baseline (after the user has reviewed an event). */
  rebaseline(c: Canary): void {
    if (!existsSync(c.path) || lstatSync(c.path).isSymbolicLink()) {
      writeFileAtomic(c.path, canaryText(c.id, c.marker), { mode: 0o600 });
    } else if (sha256(readFileNoFollow(c.path, 64 * 1024)) !== sha256(canaryText(c.id, c.marker))) {
      writeFileAtomic(c.path, canaryText(c.id, c.marker), { mode: 0o600 });
    }
    this.db
      .prepare('UPDATE canaries SET baseline = ? WHERE id = ?')
      .run(JSON.stringify(snapshot(c.path)), c.id);
  }

  /** Compare every canary with its baseline. Reads contents only if metadata changed. */
  checkFiles(canaries = this.list()): CanaryFinding[] {
    const out: CanaryFinding[] = [];
    for (const c of canaries) out.push(...checkCanaryFile(c));
    return out;
  }

  markers(): Map<string, string> {
    return new Map(this.list().map((c) => [c.marker, c.id]));
  }
}

export function checkCanaryFile(c: Canary): CanaryFinding[] {
  const base = { canaryId: c.id, path: c.path };
  if (!existsSync(c.path)) {
    let isLink = false;
    try {
      isLink = lstatSync(c.path).isSymbolicLink();
    } catch {
      /* missing */
    }
    return [
      {
        ...base,
        kind: isLink ? 'replaced' : 'missing',
        confidence: 'high',
        detail: isLink ? 'canary replaced by a dangling symlink' : 'canary file was deleted',
      },
    ];
  }
  const st = lstatSync(c.path);
  if (st.isSymbolicLink() || !st.isFile())
    return [
      {
        ...base,
        kind: 'replaced',
        confidence: 'high',
        detail: 'canary is no longer a regular file',
      },
    ];
  const b = c.baseline;
  if (st.ino !== b.ino)
    return [
      {
        ...base,
        kind: 'replaced',
        confidence: 'high',
        detail: 'canary file was replaced (inode changed)',
      },
    ];
  if (st.size !== b.size || st.mtimeMs !== b.mtimeMs || st.ctimeMs !== b.ctimeMs) {
    const digest = sha256(readFileNoFollow(c.path, 64 * 1024));
    if (digest !== b.sha256)
      return [{ ...base, kind: 'modified', confidence: 'high', detail: 'canary content changed' }];
    return [
      {
        ...base,
        kind: 'modified',
        confidence: 'low',
        detail: 'canary metadata changed (content intact)',
      },
    ];
  }
  if (st.atimeMs > b.atimeMs)
    return [
      {
        ...base,
        kind: 'accessed',
        confidence: 'low',
        detail:
          'access time advanced: the file may have been read (atime support depends on the filesystem)',
      },
    ];
  return [];
}

/** Search text for any known marker. */
export function findMarkers(text: string, markers: Map<string, string>): MarkerHit[] {
  if (!text.includes(MARKER_PREFIX)) return [];
  const hits: MarkerHit[] = [];
  MARKER_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MARKER_RE.exec(text)) !== null) {
    const canaryId = markers.get(m[0]);
    if (canaryId)
      hits.push({ marker: m[0], canaryId, line: text.slice(0, m.index).split('\n').length });
  }
  return hits;
}

/** Scan a whole file to EOF in bounded chunks (no size cap). */
export function scanWholeFile(file: string, markers: Map<string, string>): MarkerHit[] {
  const hits: MarkerHit[] = [];
  let offset = 0;
  for (;;) {
    const r = scanFileIncremental(file, offset, markers);
    hits.push(...r.hits);
    if (r.offset === offset) return hits;
    offset = r.offset;
  }
}

/**
 * Incrementally scan an append-only file (a session transcript) from `offset`.
 * Returns new hits and the offset to continue from. Bounded per call.
 */
export function scanFileIncremental(
  file: string,
  offset: number,
  markers: Map<string, string>,
  maxBytes = 16 * 1024 * 1024,
): { hits: MarkerHit[]; offset: number } {
  if (!existsSync(file)) return { hits: [], offset };
  const st = lstatSync(file);
  if (st.isSymbolicLink() || !st.isFile()) return { hits: [], offset };
  if (st.size < offset) offset = 0; // truncated or rotated
  const length = Math.min(st.size - offset, maxBytes);
  if (length <= 0) return { hits: [], offset };
  const fd = openSync(file, 'r');
  try {
    // Overlap by marker length so a marker split across reads is still found.
    const overlap = Math.min(offset, 64);
    const buf = Buffer.alloc(length + overlap);
    readSync(fd, buf, 0, buf.length, offset - overlap);
    return { hits: findMarkers(buf.toString('utf8'), markers), offset: offset + length };
  } finally {
    closeSync(fd);
  }
}
