/**
 * Foreground session supervisor.
 *
 * The agent runs as a direct child with the terminal inherited (it is an
 * interactive TUI). This process stays alive as its supervisor to:
 *  - record PIDs (with start-time tokens), status, exit code and signal;
 *  - run the live security monitor;
 *  - pause the agent (SIGSTOP) when a canary or integrity alert fires and
 *    require an explicit decision before resuming (SIGCONT) or terminating;
 *  - forward SIGTERM/SIGHUP so the agent is never orphaned;
 *  - write a session summary and report (never act on) usage-limit endings.
 *
 * Each session has its own supervisor process, so sessions are independent:
 * starting, stopping or crashing one never affects another.
 */
import { readFileSync, statSync, openSync, readSync, closeSync } from 'node:fs';
import { join } from 'node:path';
import type { ChildProcess } from 'node:child_process';
import type { App } from '../app.js';
import type { LaunchPlan, SessionService } from './service.js';
import { spawnChild } from '../process/exec.js';
import { isAlive, processStartToken, processTree, signalTree } from '../process/pid.js';
import { SessionMonitor, type MonitorAlert } from '../security/monitor.js';
import type { SecurityEvent } from '../security/events.js';
import { Git } from '../worktrees/git.js';
import { redact } from '../security/redact.js';
import { nowIso } from '../util/ids.js';

export interface SessionResult {
  id: string;
  status: 'exited' | 'failed' | 'stopped';
  exitCode: number | null;
  signal: string | null;
  usageLimitSeen: boolean;
  events: SecurityEvent[];
  summaryPath: string | null;
  durationMs: number;
}

export type PauseDecision = 'resume' | 'terminate';

export interface SupervisorHooks {
  /** Ask the human what to do while the agent is paused. Defaults to terminal + DB polling. */
  decide?: (event: SecurityEvent, abort: AbortSignal) => Promise<PauseDecision>;
  monitorIntervalMs?: number;
}

const TAIL_BYTES = 64 * 1024;

function readTail(file: string): string {
  try {
    const size = statSync(file).size;
    const len = Math.min(size, TAIL_BYTES);
    const fd = openSync(file, 'r');
    try {
      const buf = Buffer.alloc(len);
      readSync(fd, buf, 0, len, size - len);
      return buf.toString('utf8');
    } finally {
      closeSync(fd);
    }
  } catch {
    return '';
  }
}

export class Supervisor {
  private child: ChildProcess | undefined;
  private paused = false;
  private stopRequested = false;
  private killTimer: NodeJS.Timeout | undefined;
  private pauseWatch: NodeJS.Timeout | undefined;
  private pauseTamperReported = false;
  private events: SecurityEvent[] = [];
  private decisionChain: Promise<void> = Promise.resolve();
  private pendingDecision: AbortController | undefined;

  constructor(
    private readonly app: App,
    private readonly sessions: SessionService,
    private readonly hooks: SupervisorHooks = {},
  ) {}

  private update(id: string, fields: Record<string, string | number | null>): void {
    const keys = Object.keys(fields);
    const sql = `UPDATE sessions SET ${keys.map((k) => `${k} = ?`).join(', ')} WHERE id = ?`;
    this.app.db.prepare(sql).run(...keys.map((k) => fields[k]!), id);
  }

  async run(plan: LaunchPlan): Promise<SessionResult> {
    const app = this.app;
    const git = new Git();
    const started = Date.now();
    const isGit = await git.isRepo(plan.cwd);
    const headStart = isGit ? await git.head(plan.cwd) : null;
    const branch = isGit ? await git.branch(plan.cwd) : null;
    const version = await app.provider.version(plan.executable).catch(() => null);

    app.db
      .prepare(
        `INSERT INTO sessions (id, project_id, account_id, provider, kind, native_session_id, parent_session_id, handoff_id,
           worktree_id, cwd, branch, head_start, supervisor_pid, supervisor_started, status, started_at,
           settings_isolated, context_primed, executable, executable_version)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'starting', ?, ?, ?, ?, ?)`,
      )
      .run(
        plan.id,
        plan.project.id,
        plan.accountId,
        app.provider.id,
        plan.kind,
        plan.nativeSessionId,
        plan.parentSessionId,
        plan.handoffId,
        plan.worktree?.id ?? null,
        plan.cwd,
        branch,
        headStart,
        process.pid,
        processStartToken(process.pid),
        nowIso(),
        plan.isolateSettings ? 1 : 0,
        plan.contextPrimed ? 1 : 0,
        plan.executable,
        version,
      );
    this.sessions.accounts.touch(plan.accountId);
    this.sessions.projects.touch(plan.project.id);
    app.audit.record('session.start', {
      session: plan.id,
      kind: plan.kind,
      project: plan.project.id,
      account: plan.accountId,
      cwd: plan.cwd,
      worktree: plan.worktree?.name ?? null,
      nativeSessionId: plan.nativeSessionId,
      settingsIsolated: plan.isolateSettings,
      contextPrimed: plan.contextPrimed,
      withheldEnvNames: plan.withheldEnv.length,
    });

    const settingsBefore = app.provider.executableSettingsDigest(plan.profileDir);
    const child = spawnChild(plan.executable, plan.args, {
      cwd: plan.cwd,
      env: plan.env,
      stdio: 'inherit',
    });
    this.child = child;

    // Signals: Ctrl+C reaches the agent directly through the terminal's process
    // group, so the supervisor ignores SIGINT/SIGQUIT instead of dying first.
    const ignore = () => undefined;
    const onTerm = (sig: NodeJS.Signals) => this.requestStop(sig);
    process.on('SIGINT', ignore);
    process.on('SIGQUIT', ignore);
    process.on('SIGTERM', onTerm);
    process.on('SIGHUP', onTerm);
    const onExit = () => {
      if (child.pid && isAlive(child.pid) && child.exitCode === null) {
        // Take the whole agent process tree down with the supervisor, so no
        // descendant is left running (or a paused one left frozen).
        signalTree(child.pid, 'SIGTERM');
        if (this.paused) signalTree(child.pid, 'SIGCONT');
      }
    };
    process.on('exit', onExit);

    const monitor = new SessionMonitor(app, {
      profileDir: plan.profileDir,
      nativeSessionId: plan.nativeSessionId,
      cwd: plan.cwd,
      ...(this.hooks.monitorIntervalMs ? { intervalMs: this.hooks.monitorIntervalMs } : {}),
      onAlert: (a) => this.onAlert(plan, a),
    });

    const exit = await new Promise<{
      code: number | null;
      signal: NodeJS.Signals | null;
      error?: Error;
    }>((resolve) => {
      child.once('error', (error) => resolve({ code: null, signal: null, error }));
      child.once('spawn', () => {
        const token = child.pid ? processStartToken(child.pid) : null;
        this.update(plan.id, {
          child_pid: child.pid ?? null,
          child_started: token,
          status: 'running',
        });
        monitor.start();
      });
      child.once('exit', (code, signal) => resolve({ code, signal }));
    });

    // A paused agent can still be killed externally; release any pending prompt.
    this.pendingDecision?.abort();
    monitor.sweep();
    monitor.stop();
    await this.decisionChain.catch(() => undefined);
    if (this.killTimer) clearTimeout(this.killTimer);
    process.off('SIGINT', ignore);
    process.off('SIGQUIT', ignore);
    process.off('SIGTERM', onTerm);
    process.off('SIGHUP', onTerm);
    process.off('exit', onExit);

    // Hooks, helpers or env added to the account's own settings during the
    // session would run in every later session of that account.
    const settingsAfter = app.provider.executableSettingsDigest(plan.profileDir);
    if (settingsBefore?.digest !== settingsAfter?.digest) {
      this.events.push(
        app.events.record({
          severity: 'high',
          type: 'account.settings_changed',
          summary: `Program-running settings of account "${plan.accountId}" changed during session ${plan.id} (keys: ${settingsAfter?.keys.join(', ') || 'none'}). They apply to every later session of this account.`,
          details: {
            key: `account-settings:${plan.accountId}:${settingsAfter?.digest ?? 'unreadable'}`,
            file: join(plan.profileDir, 'settings.json'),
            keysBefore: settingsBefore?.keys ?? null,
            keysAfter: settingsAfter?.keys ?? null,
          },
          projectId: plan.project.id,
          sessionId: plan.id,
          accountId: plan.accountId,
          evidenceFiles: [join(plan.profileDir, 'settings.json')],
        }),
      );
    }

    // Usage limits are reported, never acted upon: no automatic account switching.
    const transcript = app.provider.findTranscript(plan.profileDir, plan.nativeSessionId, plan.cwd);
    const usageLimitSeen = transcript ? app.provider.detectUsageLimit(readTail(transcript)) : false;

    const headEnd = isGit ? await git.head(plan.cwd) : null;
    const status: SessionResult['status'] = this.stopRequested
      ? 'stopped'
      : exit.error || (exit.code !== 0 && exit.code !== null)
        ? 'failed'
        : 'exited';
    this.update(plan.id, {
      status,
      ended_at: nowIso(),
      exit_code: exit.code,
      signal: exit.signal,
      head_end: headEnd,
      usage_limit_seen: usageLimitSeen ? 1 : 0,
    });
    app.audit.record('session.end', {
      session: plan.id,
      status,
      exitCode: exit.code,
      signal: exit.signal,
      usageLimitSeen,
      error: exit.error ? exit.error.message : null,
    });

    let summaryPath: string | null = null;
    if (this.sessions.context.exists(plan.project)) {
      try {
        summaryPath = this.sessions.context.writeSessionSummary(
          plan.project,
          plan.id,
          await this.summary(plan, {
            status,
            exit,
            headStart,
            headEnd,
            branch,
            usageLimitSeen,
            git,
            isGit,
          }),
        );
      } catch {
        summaryPath = null;
      }
    }
    return {
      id: plan.id,
      status,
      exitCode: exit.code,
      signal: exit.signal,
      usageLimitSeen,
      events: this.events,
      summaryPath,
      durationMs: Date.now() - started,
    };
  }

  private async summary(
    plan: LaunchPlan,
    x: {
      status: string;
      exit: { code: number | null; signal: string | null };
      headStart: string | null;
      headEnd: string | null;
      branch: string | null;
      usageLimitSeen: boolean;
      git: Git;
      isGit: boolean;
    },
  ): Promise<string> {
    const files = x.isGit ? await x.git.changedFiles(plan.cwd, x.headStart) : [];
    const commits =
      x.isGit && x.headStart && x.headEnd && x.headStart !== x.headEnd
        ? await x.git.log(plan.cwd, 50, `${x.headStart}..${x.headEnd}`)
        : [];
    return [
      `# Session ${plan.id}`,
      '',
      `- Project: ${plan.project.id}`,
      `- Account: ${plan.accountId}`,
      `- Kind: ${plan.kind}${plan.handoffId ? ` (handoff ${plan.handoffId})` : ''}${plan.parentSessionId ? ` (resumes ${plan.parentSessionId})` : ''}`,
      `- Native session id: ${plan.nativeSessionId}`,
      `- Working directory: \`${plan.cwd}\``,
      `- Branch: ${x.branch ?? 'n/a'}`,
      `- Status: ${x.status} (exit code ${x.exit.code ?? 'n/a'}${x.exit.signal ? `, signal ${x.exit.signal}` : ''})`,
      `- Ended: ${nowIso()}`,
      `- Usage-limit message seen: ${x.usageLimitSeen ? 'yes' : 'no'}`,
      `- Security events during session: ${this.events.length}`,
      '',
      '## Commits during session',
      '',
      ...(commits.length ? commits.map((c) => `- ${redact(c)}`) : ['- none']),
      '',
      '## Files changed (since session start, including uncommitted)',
      '',
      ...(files.length ? files.slice(0, 200).map((f) => `- \`${f}\``) : ['- none']),
      '',
    ].join('\n');
  }

  private requestStop(sig: NodeJS.Signals): void {
    this.stopRequested = true;
    const c = this.child;
    if (!c?.pid || c.exitCode !== null) return;
    this.stopPauseWatch();
    // Signal the agent and everything it started (tools, shells, MCP servers).
    const tree = processTree(c.pid).map((p) => p.pid);
    for (const pid of tree) {
      try {
        process.kill(pid, 'SIGTERM');
        if (this.paused) process.kill(pid, 'SIGCONT');
      } catch {
        /* already gone */
      }
    }
    this.app.audit.record('session.signal', { signal: sig, processes: tree.length });
    this.killTimer = setTimeout(() => {
      for (const pid of tree) {
        if (pid === c.pid && c.exitCode !== null) continue;
        try {
          process.kill(pid, 'SIGKILL');
        } catch {
          /* ignore */
        }
      }
    }, 5000);
    this.killTimer.unref();
  }

  private onAlert(plan: LaunchPlan, a: MonitorAlert): void {
    const security = this.sessions.security;
    const ctx = { projectId: plan.project.id, sessionId: plan.id, accountId: plan.accountId };
    let recorded: SecurityEvent[] = [];
    if (a.kind === 'canary-file') {
      recorded = security.recordCanaryFindings(a.findings, ctx);
    } else if (a.kind === 'marker') {
      const lines = readFileSync(a.transcript, 'utf8').split('\n');
      const excerpt = a.hits
        .slice(0, 10)
        .map((h) => `line ${h.line}: ${(lines[h.line - 1] ?? '').slice(0, 2000)}`)
        .join('\n');
      const e = security.recordMarkerSighting(`transcript:${plan.nativeSessionId}`, a.hits, {
        ...ctx,
        excerpt: `transcript: ${a.transcript}\n${excerpt}`,
      });
      if (e) recorded = [e];
    } else if (a.kind === 'error') {
      recorded = [
        this.app.events.record({
          severity: 'high',
          type: 'monitor.error',
          summary: `Security monitoring for session ${plan.id} failed: ${a.message.slice(0, 200)}`,
          details: { key: `monitor-error:${plan.id}` },
          ...ctx,
        }),
      ];
    } else if (a.kind === 'integrity') {
      if (!this.app.events.hasOpen('integrity.mismatch', 'integrity'))
        recorded = [
          this.app.events.record({
            severity: this.app.strict ? 'high' : 'medium',
            type: 'integrity.mismatch',
            summary: `Protected DevHarness file(s) changed during session ${plan.id}.`,
            details: { key: 'integrity', findings: a.result.findings },
            ...ctx,
          }),
        ];
    }
    this.events.push(...recorded);
    const pauseWorthy = recorded.find((e) => e.severity === 'high' || e.severity === 'critical');
    if (pauseWorthy)
      this.decisionChain = this.decisionChain.then(() => this.pauseAndAsk(plan, pauseWorthy));
  }

  /**
   * While paused, check every 500 ms that the agent and all its descendants are
   * still stopped. Anything that was continued by someone other than the user
   * (e.g. a helper the agent started earlier running `kill -CONT`) is stopped
   * again and reported once as a critical event.
   */
  private startPauseWatch(plan: LaunchPlan, root: number): void {
    this.stopPauseWatch();
    this.pauseTamperReported = false;
    this.pauseWatch = setInterval(() => {
      if (!this.paused) return;
      const running = processTree(root).filter((p) => p.stat !== '?' && !p.stat.startsWith('T'));
      if (!running.length) return;
      signalTree(root, 'SIGSTOP');
      if (this.pauseTamperReported) return;
      this.pauseTamperReported = true;
      const e = this.app.events.record({
        severity: 'critical',
        type: 'session.pause_tampered',
        summary: `A process of paused session ${plan.id} was resumed without your decision; it was stopped again.`,
        details: {
          key: `pause-tamper:${plan.id}`,
          pids: running.map((p) => p.pid),
        },
        projectId: plan.project.id,
        sessionId: plan.id,
        accountId: plan.accountId,
      });
      this.events.push(e);
      process.stderr.write(
        `\r\n[DevHarness] CRITICAL: something resumed the paused agent (event ${e.id}). It was stopped again.\r\n`,
      );
    }, 500);
    this.pauseWatch.unref();
  }

  private stopPauseWatch(): void {
    if (this.pauseWatch) clearInterval(this.pauseWatch);
    this.pauseWatch = undefined;
  }

  private async pauseAndAsk(plan: LaunchPlan, event: SecurityEvent): Promise<void> {
    const c = this.child;
    if (!c?.pid || c.exitCode !== null || this.paused) return;
    const root = c.pid;
    // Stop the agent first (so it cannot start anything new), then every
    // descendant. Repeat once to catch processes forked in between.
    try {
      process.kill(root, 'SIGSTOP');
    } catch {
      return;
    }
    signalTree(root, 'SIGSTOP');
    const frozen = signalTree(root, 'SIGSTOP');
    this.paused = true;
    this.update(plan.id, { status: 'paused' });
    this.app.audit.record('session.pause', {
      session: plan.id,
      event: event.id,
      processes: frozen.length,
    });
    this.startPauseWatch(plan, root);
    const err = (l: string) => process.stderr.write(l + '\r\n');
    err('');
    err('\u0007==================== DEVHARNESS SECURITY ALERT ====================');
    err(
      `Session ${plan.id} (project ${plan.project.id}, account ${plan.accountId}) has been PAUSED.`,
    );
    err(`Event ${event.id} [${event.severity}] ${event.summary}`);
    if (event.evidenceDir) err(`Evidence preserved in: ${event.evidenceDir}`);
    err(`Investigate from another terminal: devharness security events show ${event.id}`);
    err(
      this.app.strict
        ? 'Type "resume" or "terminate" here and press Enter.'
        : 'Press [r] to resume the agent or [t] to terminate it.',
    );
    err(
      `(Or from another terminal: devharness security events ack ${event.id} --resume | --terminate)`,
    );
    err('=================================================================');

    const abort = new AbortController();
    this.pendingDecision = abort;
    const decide =
      this.hooks.decide ?? ((e, s) => defaultDecide(this.app, e, s, { typed: this.app.strict }));
    let decision: PauseDecision;
    try {
      decision = await decide(event, abort.signal);
    } finally {
      abort.abort();
    }
    this.stopPauseWatch();
    if (c.exitCode !== null) return;
    if (this.app.events.get(event.id)?.status === 'open')
      this.app.events.acknowledge(event.id, `${decision} (decided at the paused session prompt)`);
    this.app.audit.record('session.decision', { session: plan.id, event: event.id, decision });
    if (decision === 'terminate') {
      this.paused = true; // requestStop sends SIGCONT after SIGTERM
      this.requestStop('SIGTERM');
      return;
    }
    // Descendants first, the agent last; then ask its TUI to redraw.
    signalTree(root, 'SIGCONT', true);
    try {
      process.kill(root, 'SIGWINCH');
    } catch {
      /* gone */
    }
    this.paused = false;
    this.update(plan.id, { status: 'running' });
    err('[DevHarness] Session resumed by explicit user decision.');
  }
}

/**
 * Wait for a decision either from the controlling terminal or from
 * `devharness security events ack <id>`. In STRICT mode (typed) the user must
 * type the whole word and press Enter, so a stray keystroke meant for the agent
 * cannot resume it; pending input is discarded first.
 */
export function defaultDecide(
  app: App,
  event: SecurityEvent,
  signal: AbortSignal,
  opts: { typed?: boolean } = {},
): Promise<PauseDecision> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (d: PauseDecision) => {
      if (done) return;
      done = true;
      clearInterval(poll);
      if (stdin.isTTY) {
        stdin.off('data', onData);
        stdin.pause();
      }
      resolve(d);
    };
    const stdin = process.stdin;
    const armedAt = Date.now();
    let typed = '';
    const onData = (b: Buffer) => {
      // Ignore input that was already buffered when the alert appeared.
      if (Date.now() - armedAt < 300) return;
      const s = b.toString('utf8');
      if (s.includes('\u0003')) return finish('terminate');
      if (!opts.typed) {
        const k = s.toLowerCase();
        if (k === 'r') finish('resume');
        else if (k === 't') finish('terminate');
        return;
      }
      for (const ch of s) {
        if (ch === '\r' || ch === '\n') {
          const word = typed.trim().toLowerCase();
          typed = '';
          process.stderr.write('\r\n');
          if (word === 'resume') return finish('resume');
          if (word === 'terminate') return finish('terminate');
          process.stderr.write('Type "resume" or "terminate" and press Enter: ');
        } else if (ch === '\u007f' || ch === '\b') {
          typed = typed.slice(0, -1);
        } else if (ch >= ' ' && typed.length < 20) {
          typed += ch;
          process.stderr.write(ch);
        }
      }
    };
    if (stdin.isTTY) {
      // The paused agent had the terminal in raw mode; keep it that way so the
      // agent's terminal state is intact when it continues.
      stdin.setRawMode(true);
      stdin.on('data', onData);
      stdin.resume();
    }
    const poll = setInterval(() => {
      const e = app.events.get(event.id);
      // Resolutions are written as "<decision>: <note>"; only the prefix counts.
      if (e && e.status === 'acknowledged')
        finish(/^terminate\b/i.test(e.resolution ?? '') ? 'terminate' : 'resume');
    }, 1000);
    signal.addEventListener('abort', () => finish('terminate'));
  });
}
