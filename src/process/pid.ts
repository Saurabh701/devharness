/**
 * PID ownership checks. A PID alone is not an identity: the OS reuses them.
 * DevHarness records each process's start time when it spawns it and only
 * signals a PID whose current start time still matches the recorded one.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

export function isAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (e) {
    return (e as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** Opaque, stable start-time token for a PID, or null if it is not running. */
export function processStartToken(pid: number): string | null {
  if (!Number.isInteger(pid) || pid <= 1) return null;
  try {
    if (process.platform === 'linux') {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
      return fields[19] ?? null; // starttime in clock ticks since boot
    }
    const out = execFileSync('/bin/ps', ['-o', 'lstart=', '-p', String(pid)], {
      encoding: 'utf8',
      env: { PATH: '/bin:/usr/bin', LC_ALL: 'C' },
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
    }).trim();
    return out || null;
  } catch {
    return null;
  }
}

/** True only if `pid` is alive AND is the same process we recorded. */
export function isSameProcess(pid: number | null, token: string | null): boolean {
  if (!pid || !token) return false;
  if (!isAlive(pid)) return false;
  return processStartToken(pid) === token;
}

export function signalVerified(pid: number, token: string, signal: NodeJS.Signals): boolean {
  if (!isSameProcess(pid, token)) return false;
  try {
    process.kill(pid, signal);
    return true;
  } catch {
    return false;
  }
}
