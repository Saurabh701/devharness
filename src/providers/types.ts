import type { ValidatedExecutable } from '../process/exec.js';

/**
 * Only fields known to be non-secret are ever surfaced. Email addresses,
 * organisation names, tokens and any unknown fields are dropped.
 */
export interface SafeAuthStatus {
  loggedIn: boolean | null;
  authMethod: string | null;
  apiProvider: string | null;
  subscriptionType: string | null;
  loginExpiresAt: string | null;
  error: string | null;
}

export interface SessionLaunch {
  /** Pre-assigned native session id for a new session (documented --session-id). */
  nativeSessionId?: string;
  /** Native session id to resume (documented --resume). Same account only. */
  resumeNativeSessionId?: string;
  /** Exclude project/local settings sources (hooks, permissions) from the launch. */
  isolateProjectSettings: boolean;
  /** Trusted, DevHarness-authored text appended to the system prompt. */
  trustedSystemAppend?: string;
  /** First user message (references files by path; contains no file contents). */
  initialPrompt?: string;
  displayName?: string;
  /** Extra directories the agent may read (e.g. main-repo .devharness/ from a worktree). */
  addDirs?: string[];
}

/**
 * A coding-agent integration. Claude Code is the only implementation today;
 * the interface exists so another agent can be added without touching
 * session orchestration.
 */
export interface AgentProvider {
  readonly id: string;
  readonly displayName: string;
  readonly binaryName: string;
  readonly installHelp: string;
  locate(configured: string | null, envPath?: string): ValidatedExecutable | null;
  version(exe: string): Promise<string | null>;
  profileEnv(profileDir: string): Record<string, string>;
  loginArgs(): string[];
  logoutArgs(): string[];
  authStatus(exe: string, env: Record<string, string>): Promise<SafeAuthStatus>;
  sessionArgs(launch: SessionLaunch): string[];
  findTranscript(profileDir: string, nativeSessionId: string, cwd?: string): string | null;
  transcriptFiles(profileDir: string, nativeSessionId: string, cwd?: string): string[];
  executableSettingsDigest(profileDir: string): { digest: string; keys: string[] } | null;
  /** Repository files that can change agent behaviour (hooks, permissions, MCP). */
  projectSettingsFiles(cwd: string): string[];
  /** Heuristic: did the session end on a usage-limit message? Report-only. */
  detectUsageLimit(transcriptTail: string): boolean;
}
