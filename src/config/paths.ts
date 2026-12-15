import { homedir } from 'node:os';
import { join, resolve } from 'node:path';

/** All DevHarness-owned locations, derived from one home directory. */
export interface Paths {
  home: string;
  config: string;
  accounts: string;
  accountsCanaryDir: string;
  projects: string;
  worktrees: string;
  data: string;
  database: string;
  backups: string;
  logs: string;
  auditLog: string;
  auditCheckpoint: string;
  security: string;
  integrityKey: string;
  integrityManifest: string;
  canaries: string;
  evidence: string;
  locks: string;
}

export function resolveHome(env: NodeJS.ProcessEnv = process.env): string {
  const override = env.DEVHARNESS_HOME;
  if (override && override.trim() !== '') return resolve(override);
  return join(homedir(), '.devharness');
}

export function buildPaths(home: string): Paths {
  const data = join(home, 'data');
  const security = join(home, 'security');
  const logs = join(home, 'logs');
  const accounts = join(home, 'accounts');
  return {
    home,
    config: join(home, 'config.yaml'),
    accounts,
    accountsCanaryDir: join(accounts, '.devharness-canary'),
    projects: join(home, 'projects'),
    worktrees: join(home, 'worktrees'),
    data,
    database: join(data, 'devharness.db'),
    backups: join(data, 'backups'),
    logs,
    auditLog: join(logs, 'audit.jsonl'),
    auditCheckpoint: join(security, 'audit-head.json'),
    security,
    integrityKey: join(security, 'integrity.key'),
    integrityManifest: join(security, 'integrity.json'),
    canaries: join(security, 'canaries'),
    evidence: join(security, 'evidence'),
    locks: join(home, 'locks'),
  };
}
