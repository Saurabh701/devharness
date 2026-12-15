/**
 * Integrity manifest for DevHarness-owned critical files.
 *
 * The manifest maps file paths to SHA-256 digests and is authenticated with an
 * HMAC keyed by a random local key (security/integrity.key, mode 0600).
 *
 * Residual risk (documented in THREAT_MODEL.md): a process running as the same
 * OS user can read the key and forge a manifest. The HMAC defeats naive edits
 * and accidental corruption, not a determined same-user attacker.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, lstatSync, readFileSync, readdirSync } from 'node:fs';
import { join, relative } from 'node:path';
import { readFileNoFollow, writeFileAtomic } from './fs-safe.js';
import { nowIso } from '../util/ids.js';

export interface IntegrityEntry {
  path: string;
  sha256: string | null; // null = file expected to be absent
  label: string;
}

export interface Manifest {
  version: 1;
  created_at: string;
  app_version: string;
  /**
   * Security mode at the time of the last authorised change. Authenticated by
   * the HMAC, so hand-editing config.yaml cannot lower the effective mode.
   */
  mode?: 'strict' | 'standard';
  entries: IntegrityEntry[];
  hmac: string;
}

export interface IntegrityFinding {
  path: string;
  label: string;
  problem: 'modified' | 'missing' | 'unexpected' | 'symlink';
}

export interface IntegrityResult {
  ok: boolean;
  /** Set when the installed application build differs from the baseline (an upgrade). */
  appChanged?: { from: string; to: string };
  manifestValid: boolean;
  findings: IntegrityFinding[];
  checked: number;
}

export function sha256File(file: string): string | null {
  if (!existsSync(file)) return null;
  const st = lstatSync(file);
  if (st.isSymbolicLink() || !st.isFile()) return 'not-a-regular-file';
  return createHash('sha256').update(readFileSync(file)).digest('hex');
}

export const sha256 = (data: string | Buffer): string =>
  createHash('sha256').update(data).digest('hex');

export function ensureKey(keyFile: string): Buffer {
  if (!existsSync(keyFile))
    writeFileAtomic(keyFile, randomBytes(32).toString('hex'), { exclusive: true });
  return Buffer.from(readFileNoFollow(keyFile, 1024).trim(), 'hex');
}

function mac(key: Buffer, body: Omit<Manifest, 'hmac'>): string {
  return createHmac('sha256', key).update(JSON.stringify(body)).digest('hex');
}

/** Collect regular files under a directory (used for the installed application). */
export function listFiles(dir: string, filter: (f: string) => boolean = () => true): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d).sort()) {
      const p = join(d, name);
      const st = lstatSync(p);
      if (st.isDirectory()) walk(p);
      else if (st.isFile() && filter(p)) out.push(p);
    }
  };
  walk(dir);
  return out;
}

export function buildManifest(
  key: Buffer,
  files: { path: string; label: string }[],
  appVersion: string,
  mode: 'strict' | 'standard',
): Manifest {
  return signManifest(key, {
    version: 1,
    created_at: nowIso(),
    app_version: appVersion,
    mode,
    entries: files.map((f) => ({ path: f.path, label: f.label, sha256: sha256File(f.path) })),
  });
}

export function signManifest(key: Buffer, body: Omit<Manifest, 'hmac'>): Manifest {
  return { ...body, hmac: mac(key, body) };
}

/** True when the manifest is structurally sound and its HMAC verifies. */
export function manifestAuthentic(key: Buffer, m: Manifest | null): m is Manifest {
  if (!m || !isManifestShape(m)) return false;
  const { hmac, ...body } = m;
  const expected = Buffer.from(mac(key, body), 'utf8');
  const given = Buffer.from(hmac, 'utf8');
  // Compare byte lengths (not string lengths) before timingSafeEqual.
  return given.length === expected.length && timingSafeEqual(given, expected);
}

function isManifestShape(m: unknown): m is Manifest {
  if (!m || typeof m !== 'object') return false;
  const o = m as Record<string, unknown>;
  return (
    typeof o.hmac === 'string' &&
    typeof o.app_version === 'string' &&
    Array.isArray(o.entries) &&
    o.entries.every(
      (e: unknown) =>
        !!e &&
        typeof e === 'object' &&
        typeof (e as IntegrityEntry).path === 'string' &&
        typeof (e as IntegrityEntry).label === 'string' &&
        (typeof (e as IntegrityEntry).sha256 === 'string' || (e as IntegrityEntry).sha256 === null),
    )
  );
}

export function writeManifest(file: string, m: Manifest): void {
  writeFileAtomic(file, JSON.stringify(m, null, 2) + '\n');
}

export function readManifest(file: string): Manifest | null {
  if (!existsSync(file)) return null;
  try {
    return JSON.parse(readFileNoFollow(file, 4 * 1024 * 1024)) as Manifest;
  } catch {
    return null;
  }
}

export function verifyManifest(key: Buffer, m: Manifest | null): IntegrityResult {
  if (!m) {
    return {
      ok: false,
      manifestValid: false,
      checked: 0,
      findings: [{ path: '(manifest)', label: 'integrity manifest', problem: 'missing' }],
    };
  }
  if (!isManifestShape(m)) {
    return {
      ok: false,
      manifestValid: false,
      checked: 0,
      findings: [{ path: '(manifest)', label: 'integrity manifest', problem: 'modified' }],
    };
  }
  const manifestValid = manifestAuthentic(key, m);
  const findings: IntegrityFinding[] = [];
  if (!manifestValid)
    findings.push({ path: '(manifest)', label: 'integrity manifest', problem: 'modified' });
  for (const e of m.entries) {
    const actual = sha256File(e.path);
    if (actual === e.sha256) continue;
    if (actual === 'not-a-regular-file')
      findings.push({ path: e.path, label: e.label, problem: 'symlink' });
    else if (actual === null) findings.push({ path: e.path, label: e.label, problem: 'missing' });
    else if (e.sha256 === null)
      findings.push({ path: e.path, label: e.label, problem: 'unexpected' });
    else findings.push({ path: e.path, label: e.label, problem: 'modified' });
  }
  return { ok: findings.length === 0, manifestValid, findings, checked: m.entries.length };
}

export const relativeLabel = (base: string, p: string) => relative(base, p) || p;
