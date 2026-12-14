/**
 * Live monitoring for one supervised session.
 *
 *  - fs.watch on canary directories and config.yaml (event-driven, best effort:
 *    fs.watch semantics differ per OS and may coalesce or miss events);
 *  - a periodic sweep (default 3s) that re-checks canary file state and scans
 *    the session's native transcript incrementally for canary markers.
 *
 * The monitor only observes. Deciding what to do (pause, alert, ask the user)
 * is the supervisor's job, via the onAlert callback.
 */
import { watch, type FSWatcher } from 'node:fs';
import { dirname } from 'node:path';
import type { App } from '../app.js';
import {
  checkCanaryFile,
  scanFileIncremental,
  type Canary,
  type CanaryFinding,
  type MarkerHit,
} from './canary.js';
import type { IntegrityResult } from './integrity.js';

export type MonitorAlert =
  | { kind: 'canary-file'; findings: CanaryFinding[] }
  | { kind: 'marker'; hits: MarkerHit[]; transcript: string }
  | { kind: 'integrity'; result: IntegrityResult };

export interface MonitorOptions {
  profileDir: string;
  nativeSessionId: string | null;
  intervalMs?: number;
  onAlert: (a: MonitorAlert) => void;
}

export class SessionMonitor {
  private watchers: FSWatcher[] = [];
  private timer: NodeJS.Timeout | undefined;
  private transcript: string | null = null;
  private offset = 0;
  private canaries: Canary[] = [];
  private markers = new Map<string, string>();
  private reported = new Set<string>();
  private debounce: NodeJS.Timeout | undefined;
  private stopped = false;
  private pendingIntegrity: string | null = null;

  constructor(
    private readonly app: App,
    private readonly opts: MonitorOptions,
  ) {}

  start(): void {
    if (this.app.config.security.canary_detection) {
      this.canaries = this.app.canaries.list();
      this.markers = this.app.canaries.markers();
    }
    const dirs = new Set(this.canaries.map((c) => dirname(c.path)));
    dirs.add(dirname(this.app.paths.config));
    for (const d of dirs) {
      try {
        const w = watch(d, { persistent: false }, () => this.schedule());
        w.on('error', () => undefined);
        this.watchers.push(w);
      } catch {
        /* directory may not support watching; the periodic sweep still runs */
      }
    }
    // Resume sessions append to an existing transcript: only new content counts.
    this.locateTranscript(true);
    this.timer = setInterval(() => this.sweep(), this.opts.intervalMs ?? 3000);
    this.timer.unref();
  }

  private schedule(): void {
    if (this.debounce) clearTimeout(this.debounce);
    this.debounce = setTimeout(() => this.sweep(), 150);
    this.debounce.unref();
  }

  private locateTranscript(skipExisting: boolean): void {
    if (this.transcript || !this.opts.nativeSessionId) return;
    this.transcript = this.app.provider.findTranscript(
      this.opts.profileDir,
      this.opts.nativeSessionId,
    );
    if (this.transcript && skipExisting) {
      this.offset = scanFileIncremental(this.transcript, 0, new Map()).offset;
    }
  }

  /** One full check. Public so the supervisor can run a final sweep at exit. */
  sweep(): void {
    if (this.stopped) return;
    const findings = this.canaries
      .flatMap((c) => checkCanaryFile(c))
      .filter((f) => {
        const key = `${f.canaryId}:${f.kind}:${f.confidence}`;
        if (this.reported.has(key)) return false;
        this.reported.add(key);
        return true;
      });
    if (findings.length) this.opts.onAlert({ kind: 'canary-file', findings });

    // A legitimate DevHarness command in another terminal rewrites config.yaml
    // and then the manifest; require the mismatch to persist across two sweeps
    // so that brief window is not reported as tampering.
    const integrity = this.app.verifyIntegrity();
    if (!integrity.ok) {
      const key = 'integrity:' + integrity.findings.map((f) => `${f.path}:${f.problem}`).join('|');
      if (this.pendingIntegrity === key && !this.reported.has(key)) {
        this.reported.add(key);
        this.opts.onAlert({ kind: 'integrity', result: integrity });
      }
      this.pendingIntegrity = key;
    } else {
      this.pendingIntegrity = null;
    }

    this.locateTranscript(false);
    if (this.transcript && this.markers.size) {
      const r = scanFileIncremental(this.transcript, this.offset, this.markers);
      this.offset = r.offset;
      if (r.hits.length)
        this.opts.onAlert({ kind: 'marker', hits: r.hits, transcript: this.transcript });
    }
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearInterval(this.timer);
    if (this.debounce) clearTimeout(this.debounce);
    for (const w of this.watchers) w.close();
    this.watchers = [];
  }
}
