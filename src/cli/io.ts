/**
 * Terminal IO abstraction. Commands never talk to process.stdout/stdin
 * directly, so they can be tested with a scripted IO.
 */
import { createInterface } from 'node:readline/promises';
import { styleText } from 'node:util';
import { cancelled, securityBlocked } from '../util/errors.js';
import { escapeControls, maskMarkers } from '../security/injection.js';

export interface IO {
  out(line?: string): void;
  err(line?: string): void;
  readonly interactive: boolean;
  readonly color: boolean;
  /** Free-text answer. */
  ask(question: string): Promise<string>;
}

export function colorEnabled(stream: NodeJS.WriteStream = process.stdout): boolean {
  if (process.env.NO_COLOR !== undefined && process.env.NO_COLOR !== '') return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== '0') return true;
  return !!stream.isTTY && process.env.TERM !== 'dumb';
}

export class TerminalIO implements IO {
  readonly interactive = !!process.stdin.isTTY && !!process.stdout.isTTY;
  readonly color = colorEnabled();
  out(line = ''): void {
    process.stdout.write(line + '\n');
  }
  err(line = ''): void {
    process.stderr.write(line + '\n');
  }
  async ask(question: string): Promise<string> {
    const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    try {
      return (await rl.question(question)).trim();
    } finally {
      rl.close();
    }
  }
}

type Style = 'bold' | 'dim' | 'red' | 'green' | 'yellow' | 'cyan';

export function paint(io: IO, style: Style, text: string): string {
  return io.color ? styleText(style, text) : text;
}

/**
 * Print text that came from an untrusted source (repository, agent output,
 * event details). Control characters become visible escapes and canary
 * markers are masked.
 */
export function untrusted(text: string): string {
  return maskMarkers(escapeControls(text));
}

export interface ConfirmOptions {
  /** --yes was passed. */
  assumeYes?: boolean;
  /** STRICT-mode sensitive operation: --yes does not apply, a typed answer is required. */
  sensitive?: boolean;
  /** Word the user must type for sensitive confirmations. */
  typed?: string;
}

let sensitiveGuard: (() => void) | undefined;
/** Installed by the CLI action wrapper; run before every sensitive confirmation. */
export function setSensitiveGuard(fn: (() => void) | undefined): void {
  sensitiveGuard = fn;
}

/**
 * Confirmation gate. In STRICT mode a sensitive operation always needs an
 * interactive, typed confirmation; non-interactive callers are refused.
 */
export async function confirm(
  io: IO,
  question: string,
  opts: ConfirmOptions = {},
): Promise<boolean> {
  if (opts.sensitive) {
    sensitiveGuard?.();
    if (!io.interactive)
      throw securityBlocked(
        `${question}\nThis is a sensitive operation in STRICT mode and needs interactive confirmation.`,
        'Run the command in an interactive terminal.',
      );
    const word = opts.typed ?? 'yes';
    const answer = await io.ask(`${question}\nType "${word}" to continue: `);
    return answer === word;
  }
  if (opts.assumeYes) return true;
  if (!io.interactive)
    throw securityBlocked(
      `${question}\nConfirmation required.`,
      'Re-run with --yes to confirm non-interactively.',
    );
  const answer = (await io.ask(`${question} [y/N] `)).toLowerCase();
  return answer === 'y' || answer === 'yes';
}

export async function requireConfirm(
  io: IO,
  question: string,
  opts: ConfirmOptions = {},
): Promise<void> {
  if (!(await confirm(io, question, opts))) throw cancelled();
}

/** Simple aligned table without external dependencies. */
export function table(rows: string[][], header?: string[]): string {
  const all = header ? [header, ...rows] : rows;
  if (all.length === 0) return '';
  const widths = all[0]!.map((_, i) => Math.max(...all.map((r) => (r[i] ?? '').length)));
  const fmt = (r: string[]) =>
    r
      .map((c, i) => (i === r.length - 1 ? c : c.padEnd(widths[i]!)))
      .join('  ')
      .trimEnd();
  const lines = all.map(fmt);
  if (header) lines.splice(1, 0, widths.map((w) => '-'.repeat(w)).join('  '));
  return lines.join('\n');
}
