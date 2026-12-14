/**
 * Error type and exit codes shared by every DevHarness command.
 * Exit codes are part of the public CLI contract (documented in README).
 */
export const ExitCode = {
  OK: 0,
  GENERAL: 1,
  USAGE: 2,
  NOT_FOUND: 3,
  SECURITY_BLOCKED: 4,
  CONFLICT: 5,
  DEPENDENCY_MISSING: 6,
  CANCELLED: 7,
  INTERRUPTED: 130,
} as const;

export type ExitCodeValue = (typeof ExitCode)[keyof typeof ExitCode];

export class DevHarnessError extends Error {
  readonly exitCode: ExitCodeValue;
  readonly hint: string | undefined;

  constructor(message: string, exitCode: ExitCodeValue = ExitCode.GENERAL, hint?: string) {
    super(message);
    this.name = 'DevHarnessError';
    this.exitCode = exitCode;
    this.hint = hint;
  }
}

export const usageError = (msg: string, hint?: string) =>
  new DevHarnessError(msg, ExitCode.USAGE, hint);
export const notFound = (msg: string, hint?: string) =>
  new DevHarnessError(msg, ExitCode.NOT_FOUND, hint);
export const securityBlocked = (msg: string, hint?: string) =>
  new DevHarnessError(msg, ExitCode.SECURITY_BLOCKED, hint);
export const conflict = (msg: string, hint?: string) =>
  new DevHarnessError(msg, ExitCode.CONFLICT, hint);
export const cancelled = (msg = 'Cancelled.') => new DevHarnessError(msg, ExitCode.CANCELLED);
