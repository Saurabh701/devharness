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

export interface ProcInfo {
  pid: number;
  ppid: number;
  /** ps state letters; "T" means stopped. */
  stat: string;
}

/** Snapshot of all processes visible to this user (pid, parent, state). */
export function processTable(): Map<number, ProcInfo> {
  const map = new Map<number, ProcInfo>();
  try {
    const out = execFileSync('/bin/ps', ['-A', '-o', 'pid=,ppid=,stat='], {
      encoding: 'utf8',
      env: { PATH: '/bin:/usr/bin', LC_ALL: 'C' },
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 5000,
      maxBuffer: 16 * 1024 * 1024,
    });
    for (const line of out.split('\n')) {
      const m = /^\s*(\d+)\s+(\d+)\s+(\S+)/.exec(line);
      if (m) map.set(Number(m[1]), { pid: Number(m[1]), ppid: Number(m[2]), stat: m[3]! });
    }
  } catch {
    /* empty table: callers fall back to the root process only */
  }
  return map;
}

/** The root process and every descendant (breadth first, root first). */
export function processTree(root: number, table = processTable()): ProcInfo[] {
  const children = new Map<number, number[]>();
  for (const p of table.values()) {
    const list = children.get(p.ppid) ?? [];
    list.push(p.pid);
    children.set(p.ppid, list);
  }
  const out: ProcInfo[] = [];
  const queue = [root];
  const seen = new Set<number>();
  while (queue.length) {
    const pid = queue.shift()!;
    if (seen.has(pid)) continue;
    seen.add(pid);
    out.push(table.get(pid) ?? { pid, ppid: 0, stat: '?' });
    queue.push(...(children.get(pid) ?? []));
  }
  return out;
}

/** Send a signal to every process in a tree. Returns the PIDs signalled. */
export function signalTree(root: number, signal: NodeJS.Signals, rootLast = false): number[] {
  const tree = processTree(root).map((p) => p.pid);
  const order = rootLast ? [...tree.slice(1), tree[0]!] : tree;
  const done: number[] = [];
  for (const pid of order) {
    try {
      process.kill(pid, signal);
      done.push(pid);
    } catch {
      /* exited meanwhile */
    }
  }
  return done;
}

/** PIDs of this process's ancestors (parent first). */
export function ancestorPids(start = process.ppid, table = processTable()): number[] {
  const out: number[] = [];
  let pid = start;
  for (let i = 0; i < 128 && pid > 1; i++) {
    out.push(pid);
    const p = table.get(pid);
    if (!p) break;
    pid = p.ppid;
  }
  return out;
}
