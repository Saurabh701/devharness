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
  readManifest,
  verifyManifest,
  writeManifest,
  type IntegrityResult,
} from './security/integrity.js';
import { ensurePrivateDir, withFileLock } from './security/fs-safe.js';
import { ClaudeCodeProvider } from './providers/claude-code.js';
import type { AgentProvider } from './providers/types.js';
import type { IO } from './cli/io.js';
import { DevHarnessError, ExitCode } from './util/errors.js';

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
    this.events.record({
      severity: 'high',
      type: 'database.corruption',
      summary: 'The DevHarness database failed its integrity check and was recovered.',
      details: { corruptCopy: r.corruptCopy, restoredFrom: r.restoredFrom, key: r.corruptCopy },
    });
  }

  get audit(): AuditLog {
    if (!this._audit) {
      ensurePrivateDir(this.paths.logs);
      this._audit = new AuditLog(this.db, this.paths.auditLog);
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

  get strict(): boolean {
    return this.config.security.mode === 'strict';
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
    withFileLock(this.paths.config, () => {
      const cfg = structuredClone(loadConfig(this.paths.config));
      mutate(cfg);
      saveConfig(this.paths.config, cfg);
      this._config = loadConfig(this.paths.config);
      this.rebaseline();
    });
    this.audit.record('config.change', { reason, ...data });
    return this.config;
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
      for (const f of listFiles(code, (p) => p.endsWith('.js')))
        t.push({ path: f, label: `app ${f.slice(code.length + 1)}` });
    }
    return t;
  }

  rebaseline(): void {
    ensurePrivateDir(this.paths.security);
    const key = ensureKey(this.paths.integrityKey);
    writeManifest(
      this.paths.integrityManifest,
      buildManifest(key, this.integrityTargets(), `${APP_VERSION}+${APP_BUILD}`),
    );
  }

  verifyIntegrity(): IntegrityResult {
    const key = ensureKey(this.paths.integrityKey);
    const m = readManifest(this.paths.integrityManifest);
    const res = verifyManifest(key, m);
    const build = `${APP_VERSION}+${APP_BUILD}`;
    if (m && m.app_version !== build) {
      // A new build was installed: its file hashes are expected to differ. This
      // is reported (appChanged) rather than treated as tampering. A file edited
      // after the build keeps the old build id and is still reported as modified.
      res.findings = res.findings.filter((f) => !f.label.startsWith('app '));
      res.ok = res.findings.length === 0;
      res.appChanged = { from: m.app_version, to: build };
    }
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
