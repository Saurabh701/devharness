/**
 * Session orchestration: planning (validation, no side effects), records,
 * reconciliation with live processes, and safe termination.
 *
 * Supervision of a running session lives in supervisor.ts.
 */
import { existsSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import type { App } from '../app.js';
import type { Row } from '../database/db.js';
import { AccountService } from '../accounts/service.js';
import { ProjectService, type Project, type SettingsState } from '../projects/service.js';
import { ContextService, CONTEXT_DIR, type ContextFinding } from '../context/service.js';
import { WorktreeService, type Worktree } from '../worktrees/service.js';
import type { Handoff, HandoffReview } from '../handoffs/service.js';
import { TRUSTED_SYSTEM_APPEND } from '../providers/claude-code.js';
import { buildChildEnv } from '../security/env.js';
import { canonicalDir, isInside } from '../security/fs-safe.js';
import { isSameProcess, signalVerified } from '../process/pid.js';
import type { SecurityEvent } from '../security/events.js';
import type { IntegrityResult } from '../security/integrity.js';
import { SecurityService } from '../security/service.js';
import { nowIso, uuid } from '../util/ids.js';
import { conflict, notFound, securityBlocked, usageError } from '../util/errors.js';

export type SessionStatus =
  'starting' | 'running' | 'paused' | 'exited' | 'failed' | 'stopped' | 'lost';
export const ACTIVE: SessionStatus[] = ['starting', 'running', 'paused'];

export interface Session {
  id: string;
  projectId: string;
  accountId: string;
  provider: string;
  kind: 'new' | 'resume' | 'handoff';
  nativeSessionId: string | null;
  parentSessionId: string | null;
  handoffId: string | null;
  worktreeId: string | null;
  cwd: string;
  branch: string | null;
  headStart: string | null;
  headEnd: string | null;
  supervisorPid: number | null;
  supervisorStarted: string | null;
  childPid: number | null;
  childStarted: string | null;
  status: SessionStatus;
  startedAt: string;
  endedAt: string | null;
  exitCode: number | null;
  signal: string | null;
  settingsIsolated: boolean;
  contextPrimed: boolean;
  usageLimitSeen: boolean;
  executable: string | null;
  executableVersion: string | null;
}

const n = (v: unknown) => (v === null || v === undefined ? null : Number(v));
const s = (v: unknown) => (v === null || v === undefined ? null : String(v));

export const toSession = (r: Row): Session => ({
  id: String(r.id),
  projectId: String(r.project_id),
  accountId: String(r.account_id),
  provider: String(r.provider),
  kind: String(r.kind) as Session['kind'],
  nativeSessionId: s(r.native_session_id),
  parentSessionId: s(r.parent_session_id),
  handoffId: s(r.handoff_id),
  worktreeId: s(r.worktree_id),
  cwd: String(r.cwd),
  branch: s(r.branch),
  headStart: s(r.head_start),
  headEnd: s(r.head_end),
  supervisorPid: n(r.supervisor_pid),
  supervisorStarted: s(r.supervisor_started),
  childPid: n(r.child_pid),
  childStarted: s(r.child_started),
  status: String(r.status) as SessionStatus,
  startedAt: String(r.started_at),
  endedAt: s(r.ended_at),
  exitCode: n(r.exit_code),
  signal: s(r.signal),
  settingsIsolated: Number(r.settings_isolated) === 1,
  contextPrimed: Number(r.context_primed) === 1,
  usageLimitSeen: Number(r.usage_limit_seen) === 1,
  executable: s(r.executable),
  executableVersion: s(r.executable_version),
});

export interface StartRequest {
  project: Project;
  accountId: string;
  worktree?: string | null;
  /** Prime the new session with the project context (by file path). */
  context: boolean;
  handoff?: { handoff: Handoff; review: HandoffReview; relPath: string } | null;
  resumeOf?: Session | null;
}

export interface LaunchPlan {
  id: string;
  kind: Session['kind'];
  project: Project;
  accountId: string;
  profileDir: string;
  worktree: Worktree | null;
  cwd: string;
  executable: string;
  args: string[];
  env: Record<string, string>;
  withheldEnv: string[];
  nativeSessionId: string;
  settings: SettingsState;
  isolateSettings: boolean;
  contextPrimed: boolean;
  contextFindings: ContextFinding[];
  blockingEvents: SecurityEvent[];
  integrity: IntegrityResult;
  warnings: string[];
  parentSessionId: string | null;
  handoffId: string | null;
}

export class SessionService {
  readonly accounts: AccountService;
  readonly projects: ProjectService;
  readonly context: ContextService;
  readonly worktrees: WorktreeService;
  readonly security: SecurityService;

  constructor(private readonly app: App) {
    this.accounts = new AccountService(app);
    this.projects = new ProjectService(app);
    this.context = new ContextService(app);
    this.worktrees = new WorktreeService(app);
    this.security = new SecurityService(app);
  }

  get(id: string): Session {
    this.reconcile();
    const r = this.app.db.prepare('SELECT * FROM sessions WHERE id = ?').get(id) as Row | undefined;
    if (!r)
      throw notFound(
        `Unknown session "${id}".`,
        'List sessions with: devharness session list --all',
      );
    return toSession(r);
  }

  list(opts: { all?: boolean; project?: string; limit?: number } = {}): Session[] {
    this.reconcile();
    const where: string[] = [];
    const params: (string | number)[] = [];
    if (!opts.all) {
      where.push(`status IN (${ACTIVE.map(() => '?').join(',')})`);
      params.push(...ACTIVE);
    }
    if (opts.project) {
      where.push('project_id = ?');
      params.push(opts.project);
    }
    params.push(opts.limit ?? 100);
    const sql = `SELECT * FROM sessions ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY started_at DESC LIMIT ?`;
    return (this.app.db.prepare(sql).all(...params) as Row[]).map(toSession);
  }

  /**
   * Mark sessions whose supervisor and agent processes are both gone as "lost".
   * PIDs are compared together with their recorded start time, so a reused PID
   * is never mistaken for a live session.
   */
  reconcile(): void {
    const rows = (
      this.app.db
        .prepare(`SELECT * FROM sessions WHERE status IN (${ACTIVE.map(() => '?').join(',')})`)
        .all(...ACTIVE) as Row[]
    ).map(toSession);
    for (const x of rows) {
      const sup = isSameProcess(x.supervisorPid, x.supervisorStarted);
      const child = isSameProcess(x.childPid, x.childStarted);
      if (!sup && !child) {
        // Allow a just-starting session a moment before the child is recorded.
        // (Identity checked by start time, so a reused PID cannot keep it alive.)
        if (x.status === 'starting' && isSameProcess(x.supervisorPid, x.supervisorStarted))
          continue;
        this.app.db
          .prepare(
            "UPDATE sessions SET status = 'lost', ended_at = COALESCE(ended_at, ?) WHERE id = ?",
          )
          .run(nowIso(), x.id);
        this.app.audit.record('session.lost', { session: x.id });
      }
    }
  }

  isOrphaned(x: Session): boolean {
    return (
      ACTIVE.includes(x.status) &&
      !isSameProcess(x.supervisorPid, x.supervisorStarted) &&
      isSameProcess(x.childPid, x.childStarted)
    );
  }

  /** Validate a launch and compute everything needed. No side effects. */
  async plan(req: StartRequest): Promise<LaunchPlan> {
    const app = this.app;
    const warnings: string[] = [];
    const account = this.accounts.get(req.accountId);
    if (!account.enabled)
      throw usageError(
        `Account "${account.id}" is disabled.`,
        `Enable it with: devharness account enable ${account.id}`,
      );
    const executable = this.accounts.requireExecutable();
    const profileDir = this.accounts.dir(account.id);
    if (!existsSync(profileDir))
      throw notFound(
        `Profile directory for "${account.id}" is missing.`,
        `Re-create it with: devharness account login ${account.id}`,
      );

    // Working directory: the project itself, a registered worktree, or the original cwd for resume.
    let worktree: Worktree | null = null;
    let cwd = req.project.path;
    if (req.resumeOf) {
      cwd = req.resumeOf.cwd;
      if (req.resumeOf.worktreeId) {
        const r = app.db
          .prepare('SELECT name FROM worktrees WHERE id = ? AND removed_at IS NULL')
          .get(req.resumeOf.worktreeId) as Row | undefined;
        if (!r)
          throw notFound(
            'The worktree used by this session has been removed; it cannot be resumed.',
          );
        worktree = this.worktrees.get(req.project, String(r.name));
      }
    } else if (req.worktree) {
      worktree = this.worktrees.get(req.project, req.worktree);
      cwd = worktree.path;
    }
    cwd = canonicalDir(cwd);
    const allowed =
      isInside(req.project.path, cwd) ||
      (worktree !== null && isInside(canonicalDir(worktree.path), cwd));
    if (!allowed)
      throw securityBlocked(
        `Working directory ${cwd} is outside the registered project and its worktrees.`,
      );

    // Security preflight.
    const integrity = app.verifyIntegrity();
    if (!integrity.ok) {
      const msg = `Integrity check failed for ${integrity.findings.length} protected file(s).`;
      // A modified config.yaml or baseline always blocks: the mode itself is
      // read from those files, so they cannot be allowed to vouch for themselves.
      const selfVouching = integrity.findings.some(
        (f) => f.label === 'config.yaml' || f.label === 'integrity manifest',
      );
      if (app.strict || selfVouching)
        throw securityBlocked(
          msg,
          'Review with: devharness security verify   then accept with: devharness security baseline',
        );
      warnings.push(msg);
    }
    const canaryFindings =
      app.config.security.canary_detection || app.strict
        ? app.canaries.checkFiles().filter((f) => f.confidence === 'high')
        : [];
    if (canaryFindings.length) {
      // Canaries protect every account, so their events are global (no project):
      // they block sessions in every project until acknowledged.
      this.security.recordCanaryFindings(canaryFindings, { accountId: account.id });
      const msg = `${canaryFindings.length} canary file(s) were modified, replaced or removed.`;
      if (app.strict)
        throw securityBlocked(
          msg,
          'Investigate with: devharness security events   then: devharness security canary list',
        );
      warnings.push(msg);
    }
    const blockingEvents = app.events.blockingFor(req.project.id);
    if (blockingEvents.length) {
      const msg = `${blockingEvents.length} open security event(s) affect this project: ${blockingEvents.map((e) => e.id).join(', ')}`;
      if (app.strict)
        throw securityBlocked(
          msg,
          'Investigate with: devharness security events   then: devharness security events ack <id>',
        );
      warnings.push(msg);
    }

    // Repository settings that can run hooks or change permissions.
    const settings = this.projects.settingsState(req.project, cwd);
    let isolateSettings = false;
    if (!settings.trusted) {
      if (app.strict) {
        isolateSettings = true;
        warnings.push(
          `Project settings files are not trusted (${settings.files.map((f) => f.slice(cwd.length + 1)).join(', ')}); ` +
            `launching with project/local settings excluded. Review and trust them with: devharness project trust ${req.project.id}`,
        );
      } else {
        warnings.push(
          `Project settings files have not been reviewed: ${settings.files.map((f) => f.slice(cwd.length + 1)).join(', ')}`,
        );
      }
    }

    // Context priming: point the agent at files by path; never inline their content.
    const ctxDir = join(req.project.path, CONTEXT_DIR);
    const contextAvailable = this.context.exists(req.project);
    const contextPrimed =
      !req.resumeOf && (req.context || !!req.handoff) && (contextAvailable || !!req.handoff);
    // The handoff being applied was already reviewed (and confirmed) in the
    // apply loop; every other file under .devharness/ is still checked here.
    const appliedHandoff = req.handoff
      ? relative(ctxDir, req.handoff.handoff.path).split(sep).join('/')
      : null;
    const contextFindings =
      contextPrimed && contextAvailable
        ? this.context.verify(req.project).filter((f) => f.file !== appliedHandoff)
        : [];
    const addDirs: string[] = [];
    if (contextPrimed && !isInside(cwd, ctxDir)) addDirs.push(ctxDir);

    let initialPrompt: string | undefined;
    if (req.handoff) {
      initialPrompt =
        `DevHarness handoff: an earlier session${req.handoff.handoff.fromAccountId ? ` (account ${req.handoff.handoff.fromAccountId})` : ''} left a structured handoff at ` +
        `${req.handoff.handoff.path}. Read it, and the project context files in ${ctxDir} as needed, then summarise the state ` +
        `of the work and the next steps you propose. Wait for my confirmation before changing anything.`;
    } else if (contextPrimed) {
      initialPrompt =
        `DevHarness: the project context for "${req.project.id}" is in ${ctxDir} (PROJECT.md, ARCHITECTURE.md, ` +
        `CURRENT_STATE.md, DECISIONS.md, TASKS.md, CONVENTIONS.md). Read them before starting, then wait for my instructions.`;
    }

    const nativeSessionId = req.resumeOf?.nativeSessionId ?? uuid();
    const sec = app.config.security;
    const id = `s-${uuid().slice(0, 8)}`;
    const { env, withheld } = buildChildEnv(app.env, {
      mode: app.strict ? 'strict' : 'standard',
      restricted: sec.restricted_environment || app.strict,
      passthrough: sec.env_passthrough,
      // DEVHARNESS_SESSION_ID marks the agent's environment so DevHarness can
      // refuse sensitive commands the agent runs (see assertOutsideAgentSession).
      set: { ...app.provider.profileEnv(profileDir), DEVHARNESS_SESSION_ID: id },
    });
    const args = app.provider.sessionArgs({
      ...(req.resumeOf ? { resumeNativeSessionId: nativeSessionId } : { nativeSessionId }),
      isolateProjectSettings: isolateSettings,
      trustedSystemAppend: TRUSTED_SYSTEM_APPEND,
      ...(initialPrompt ? { initialPrompt } : {}),
      displayName: `devharness ${req.project.id} ${id}`,
      addDirs,
    });
    return {
      id,
      kind: req.resumeOf ? 'resume' : req.handoff ? 'handoff' : 'new',
      project: req.project,
      accountId: account.id,
      profileDir,
      worktree,
      cwd,
      executable,
      args,
      env,
      withheldEnv: withheld,
      nativeSessionId,
      settings,
      isolateSettings,
      contextPrimed,
      contextFindings,
      blockingEvents,
      integrity,
      warnings,
      parentSessionId: req.resumeOf?.id ?? null,
      handoffId: req.handoff?.handoff.id ?? null,
    };
  }

  /** Validate that a native resume is possible: same account, transcript present. */
  assertResumable(prev: Session, accountId: string): void {
    if (ACTIVE.includes(prev.status)) throw conflict(`Session ${prev.id} is still active.`);
    if (!prev.nativeSessionId)
      throw usageError(`Session ${prev.id} has no native session id to resume.`);
    if (accountId !== prev.accountId)
      throw usageError(
        `Native sessions cannot be resumed across accounts (session ${prev.id} belongs to "${prev.accountId}").`,
        `Start a new session with portable context instead:\n  devharness session handoff ${prev.id}\n  devharness handoff apply latest --project ${prev.projectId} --account ${accountId}`,
      );
    const t = this.app.provider.findTranscript(
      this.accounts.dir(prev.accountId),
      prev.nativeSessionId,
    );
    if (!t)
      throw notFound(
        `No native transcript found for session ${prev.id}; Claude Code may not have saved it.`,
      );
  }

  /** Stop a session: signal its supervisor (which stops the agent cleanly), or the agent if orphaned. */
  async stop(
    id: string,
    force = false,
  ): Promise<{ signalled: 'supervisor' | 'agent' | 'none'; stopped: boolean }> {
    const x = this.get(id);
    if (!ACTIVE.includes(x.status)) return { signalled: 'none', stopped: true };
    const sig: NodeJS.Signals = force ? 'SIGKILL' : 'SIGTERM';
    let signalled: 'supervisor' | 'agent' | 'none' = 'none';
    if (
      !force &&
      x.supervisorPid &&
      x.supervisorStarted &&
      signalVerified(x.supervisorPid, x.supervisorStarted, 'SIGTERM')
    ) {
      signalled = 'supervisor';
    } else if (x.childPid && x.childStarted && signalVerified(x.childPid, x.childStarted, sig)) {
      signalled = 'agent';
      if (x.status === 'paused') signalVerified(x.childPid, x.childStarted, 'SIGCONT');
    }
    this.app.audit.record('session.stop.request', { session: id, signalled, force });
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      // The agent exiting is what matters; its supervisor then records the end state.
      if (!isSameProcess(x.childPid, x.childStarted)) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    const stopped = !isSameProcess(x.childPid, x.childStarted);
    if (stopped) {
      this.app.db
        .prepare(
          "UPDATE sessions SET status = 'stopped', ended_at = COALESCE(ended_at, ?) WHERE id = ? AND status IN ('starting','running','paused')",
        )
        .run(nowIso(), id);
    }
    return { signalled, stopped };
  }
}
