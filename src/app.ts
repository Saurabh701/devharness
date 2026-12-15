/**
 * Application composition root. Builds every service once and wires them
 * together explicitly (constructor injection; no container framework).
 */
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildPaths, resolveHome, type Paths } from './config/paths.js';
import { loadConfig, saveConfig } from './config/config.js';
import type { Config } from './config/schema.js';
import { backupDatabase, latestBackup, openDatabase, type OpenResult } from './database/db.js';
import type { Database } from './database/sqlite.js';
import { AuditLog } from './security/audit.js';
import { SecurityEvents } from './security/events.js';
import { CanaryService } from './security/canary.js';
import {
  buildManifest,
  ensureKey,
  listFiles,
  manifestAuthentic,
  readManifest,
  sha256File,
  signManifest,
  verifyManifest,
  writeManifest,
  type IntegrityResult,
} from './security/integrity.js';
import { ensurePrivateDir, withFileLock } from './security/fs-safe.js';
import { ClaudeCodeProvider } from './providers/claude-code.js';
import type { AgentProvider } from './providers/types.js';
import type { IO } from './cli/io.js';
import { DevHarnessError, ExitCode, securityBlocked } from './util/errors.js';
import { ancestorPids, isSameProcess } from './process/pid.js';
import type { Row } from './database/db.js';

export const APP_VERSION = readVersion();
/** Content-derived id written by scripts/postbuild.mjs; "dev" when running from source. */
export const APP_BUILD = readBuildId();

function readBuildId(): string {
  try {
    const f = join(dirname(fileURLToPath(import.meta.url)), 'build-info.json');
    if (existsSync(f))
      return String((JSON.parse(readFileSync(f, 'utf8')) as { buildId?: string }).buildId ?? 'dev');
  } catch {
    /* fall through */
  }
  return 'dev';
}

function readVersion(): string {
  try {
    const here = dirname(fileURLToPath(import.meta.url));
    for (const p of [join(here, '..', 'package.json'), join(here, '..', '..', 'package.json')]) {
      if (existsSync(p)) {
        const pkg = JSON.parse(readFileSync(p, 'utf8')) as { name?: string; version?: string };
        if (pkg.name === 'devharness' && pkg.version) return pkg.version;
      }
    }
  } catch {
    /* fall through */
  }
  return '0.0.0';
}

/** Directory of the running application code (dist/ when installed). */
export function appCodeDir(): string {
  return dirname(fileURLToPath(import.meta.url));
}

export interface AppOptions {
  home?: string;
  io: IO;
  provider?: AgentProvider;
  env?: NodeJS.ProcessEnv;
}

export class App {
  readonly paths: Paths;
  readonly io: IO;
  readonly provider: AgentProvider;
  readonly env: NodeJS.ProcessEnv;
  private _config: Config | undefined;
  private _db: Database | undefined;
  private _audit: AuditLog | undefined;
  private _events: SecurityEvents | undefined;
  private _canaries: CanaryService | undefined;
  dbRecovery: OpenResult['recovered'];

  constructor(opts: AppOptions) {
    this.env = opts.env ?? process.env;
    this.paths = buildPaths(opts.home ?? resolveHome(this.env));
    this.io = opts.io;
    this.provider = opts.provider ?? new ClaudeCodeProvider();
  }

  get initialized(): boolean {
    return existsSync(this.paths.config) && existsSync(this.paths.database);
  }

  requireInit(): void {
    if (!this.initialized)
      throw new DevHarnessError(
        `DevHarness is not initialised at ${this.paths.home}.`,
        ExitCode.USAGE,
        'Run: devharness init',
      );
  }

  get config(): Config {
    if (!this._config) this._config = loadConfig(this.paths.config);
    return this._config;
  }

  get db(): Database {
    if (!this._db) {
      ensurePrivateDir(this.paths.data);
      const res = openDatabase(this.paths.database, this.paths.backups);
      this._db = res.db;
      this.dbRecovery = res.recovered;
      // _db is assigned above, so the audit/event services can be built now.
      if (res.recovered) this.reportRecovery();
      this.maybeBackup();
    }
    return this._db;
  }

  /** Keep a recent consistent copy for corruption recovery (at most one per 24h). */
  private maybeBackup(): void {
    try {
      const last = latestBackup(this.paths.backups);
      if (!last || Date.now() - statSync(last).mtimeMs > 24 * 3600 * 1000)
        backupDatabase(this._db!, this.paths.backups);
    } catch {
      /* a failed backup must never block normal operation */
    }
  }

  private reportRecovery(): void {
    const r = this.dbRecovery;
    if (!r) return;
    // Bring the audit mirror back in line with the log file before writing to
    // it, so the chain continues instead of forking with reused sequence numbers.
    const resynced = this.audit.resyncFromFile();
    this.events.record({
      severity: 'high',
      type: 'database.corruption',
      summary:
        'The DevHarness database failed its integrity check and was recovered from a backup. Security events and sessions recorded after that backup may be missing; review before acknowledging.',
      details: {
        corruptCopy: r.corruptCopy,
        restoredFrom: r.restoredFrom,
        auditRecordsRestored: resynced,
        key: r.corruptCopy,
      },
    });
  }

  get audit(): AuditLog {
    if (!this._audit) {
      ensurePrivateDir(this.paths.logs);
      ensurePrivateDir(this.paths.security);
      this._audit = new AuditLog(this.db, this.paths.auditLog, this.paths.auditCheckpoint, () =>
        ensureKey(this.paths.integrityKey),
      );
    }
    return this._audit;
  }

  get events(): SecurityEvents {
    if (!this._events) this._events = new SecurityEvents(this.db, this.audit, this.paths.evidence);
    return this._events;
  }

  get canaries(): CanaryService {
    if (!this._canaries) this._canaries = new CanaryService(this.db);
    return this._canaries;
  }

  /**
   * Effective STRICT flag. STRICT applies when config.yaml says so, OR when the
   * HMAC-authenticated baseline says so (a hand edit of config.yaml cannot lower
   * the mode), OR when no authentic baseline exists for an installed home
   * (fail closed).
   */
  get strict(): boolean {
    if (this.config.security.mode === 'strict') return true;
    const m = this.authenticManifest();
    if (m === undefined) return false; // not initialised yet
    return m === null || m.mode !== 'standard';
  }

  /** undefined: no baseline yet (fresh home); null: present but not authentic. */
  private authenticManifest(): import('./security/integrity.js').Manifest | null | undefined {
    if (!existsSync(this.paths.integrityManifest)) return undefined;
    const m = readManifest(this.paths.integrityManifest);
    return manifestAuthentic(ensureKey(this.paths.integrityKey), m) ? m : null;
  }

  /**
   * Locked read-modify-write of config.yaml: reload from disk under a
   * cross-process lock, apply the mutation, validate, save, refresh the
   * integrity baseline and audit. Concurrent DevHarness commands therefore
   * never lose each other's changes.
   */
  updateConfig(
    mutate: (cfg: Config) => void,
    reason: string,
    data: Record<string, unknown> = {},
  ): Config {
    ensurePrivateDir(this.paths.home);
    withFileLock(this.paths.locks, 'config.yaml', () => {
      this.assertConfigBaselined();
      const cfg = structuredClone(loadConfig(this.paths.config));
      mutate(cfg);
      saveConfig(this.paths.config, cfg);
      this._config = loadConfig(this.paths.config);
      this.rebaselineConfigOnly();
    });
    this.audit.record('config.change', { reason, ...data });
    return this.config;
  }

  /**
   * Refuse to build on a config.yaml that was changed outside DevHarness:
   * otherwise any routine command would silently bless the hand edit.
   */
  private assertConfigBaselined(): void {
    const m = this.authenticManifest();
    if (m === undefined) return; // initialisation in progress
    const entry = m?.entries.find((e) => e.label === 'config.yaml');
    if (!m || !entry || entry.sha256 !== sha256File(this.paths.config))
      throw new DevHarnessError(
        'config.yaml no longer matches the integrity baseline (changed outside DevHarness, or the baseline is invalid).',
        ExitCode.SECURITY_BLOCKED,
        'Review it with: devharness security verify   then accept with: devharness security baseline',
      );
  }

  /**
   * After an authorised config change, update ONLY the config.yaml entry and the
   * recorded mode. Application-file entries are kept as they are, so a config
   * change can never accept tampered application code.
   */
  private rebaselineConfigOnly(): void {
    const key = ensureKey(this.paths.integrityKey);
    const m = readManifest(this.paths.integrityManifest);
    if (!manifestAuthentic(key, m)) {
      if (m === null && !existsSync(this.paths.integrityManifest)) return this.rebaseline();
      return; // leave the invalid manifest in place: it stays a finding
    }
    const { hmac: _old, ...body } = m;
    void _old;
    writeManifest(
      this.paths.integrityManifest,
      signManifest(key, {
        ...body,
        mode: this.config.security.mode,
        entries: body.entries.map((e) =>
          e.label === 'config.yaml' ? { ...e, sha256: sha256File(e.path) } : e,
        ),
      }),
    );
  }

  /**
   * Sensitive operations (acknowledging events, trusting settings, accepting a
   * baseline, weakening the mode) must come from the user, not from an agent
   * DevHarness launched. Refuse when this process descends from a live agent
   * process, or carries the session marker DevHarness puts in agent
   * environments. Same-user code can evade both (see THREAT_MODEL.md), so this
   * is a tripwire, not a boundary.
   */
  assertOutsideAgentSession(): void {
    const marker = this.env.DEVHARNESS_SESSION_ID;
    if (marker)
      throw securityBlocked(
        `Refused: this command was started from inside DevHarness session ${marker}.`,
        'Run sensitive commands yourself, from a terminal that is not running an agent.',
      );
    const rows = this.db
      .prepare(
        "SELECT id, child_pid, child_started FROM sessions WHERE status IN ('starting','running','paused') AND child_pid IS NOT NULL",
      )
      .all() as Row[];
    if (!rows.length) return;
    const ancestors = new Set(ancestorPids());
    for (const r of rows) {
      const pid = Number(r.child_pid);
      if (
        ancestors.has(pid) &&
        isSameProcess(pid, r.child_started ? String(r.child_started) : null)
      )
        throw securityBlocked(
          `Refused: this command is running inside the agent process tree of session ${String(r.id)}.`,
          'Run sensitive commands yourself, from a terminal that is not running an agent.',
        );
    }
  }

  /** Files whose unexpected modification is a security signal. */
  integrityTargets(): { path: string; label: string }[] {
    // Canary files are deliberately NOT hashed here: reading them would advance
    // their access time and blind the canary access check. They carry their own
    // baselines (see security/canary.ts).
    const t = [{ path: this.paths.config, label: 'config.yaml' }];
    const code = appCodeDir();
    // Only hash installed application files (dist/), not a dev checkout's src/.
    if (/[\\/]dist$/.test(code)) {
      // All shipped code plus the metadata that decides how changes are reported
      // (build-info.json) and the package manifest.
      for (const f of listFiles(code, (p) => p.endsWith('.js') || p.endsWith('.json')))
        t.push({ path: f, label: `app ${f.slice(code.length + 1)}` });
      const pkg = join(code, '..', 'package.json');
      if (existsSync(pkg)) t.push({ path: pkg, label: 'app package.json' });
    }
    return t;
  }

  rebaseline(): void {
    ensurePrivateDir(this.paths.security);
    const key = ensureKey(this.paths.integrityKey);
    writeManifest(
      this.paths.integrityManifest,
      buildManifest(
        key,
        this.integrityTargets(),
        `${APP_VERSION}+${APP_BUILD}`,
        this.config.security.mode,
      ),
    );
  }

  verifyIntegrity(): IntegrityResult {
    const key = ensureKey(this.paths.integrityKey);
    const m = readManifest(this.paths.integrityManifest);
    const res = verifyManifest(key, m);
    const build = `${APP_VERSION}+${APP_BUILD}`;
    // A different build id is only a hint that this may be an upgrade. The build
    // id is not secret (anyone can recompute or edit it), so changed application
    // files remain findings either way and must be accepted with an explicit,
    // confirmed `devharness security baseline`.
    if (m && typeof m.app_version === 'string' && m.app_version !== build)
      res.appChanged = { from: m.app_version, to: build };
    return res;
  }

  close(): void {
    try {
      this._db?.close();
    } catch {
      /* ignore */
    }
  }
}
