/**
 * Child-process environment construction.
 *
 * Child processes never inherit the full parent environment in STRICT mode:
 * only an allowlist passes through. In STANDARD mode the environment is
 * inherited minus a denylist of secret-looking names. In BOTH modes the
 * variables that could override per-account authentication are removed, so a
 * stray ANTHROPIC_API_KEY cannot silently replace the account the user chose.
 */
import type { SecurityMode } from '../config/schema.js';

/** Variables a coding agent and its tools legitimately need. */
export const BASE_ALLOWLIST = [
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'TERM',
  'COLORTERM',
  'TERM_PROGRAM',
  'TERM_PROGRAM_VERSION',
  'LANG',
  'LANGUAGE',
  'TZ',
  'TMPDIR',
  'EDITOR',
  'VISUAL',
  'PAGER',
  'NO_COLOR',
  'FORCE_COLOR',
  'COLUMNS',
  'LINES',
  'SSH_AUTH_SOCK',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'no_proxy',
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'XDG_CONFIG_HOME',
  'XDG_DATA_HOME',
  'XDG_CACHE_HOME',
  'XDG_RUNTIME_DIR',
];

/** Prefixes that pass through the allowlist (locale only). */
const ALLOW_PREFIXES = ['LC_'];

/** Always removed: they would override or redirect the selected account's auth. */
export const AUTH_OVERRIDE_VARS = [
  'ANTHROPIC_API_KEY',
  'ANTHROPIC_AUTH_TOKEN',
  'ANTHROPIC_BASE_URL',
  'CLAUDE_CODE_OAUTH_TOKEN',
  'CLAUDE_CONFIG_DIR',
  'CLAUDE_CODE_USE_BEDROCK',
  'CLAUDE_CODE_USE_VERTEX',
  'CLAUDE_CODE_USE_FOUNDRY',
  'DEVHARNESS_HOME',
  'DEVHARNESS_SESSION_ID',
];

const SECRET_NAME_RE =
  /(SECRET|TOKEN|PASSWORD|PASSWD|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|SESSION|COOKIE|AUTH|_KEY$|_PAT$|(^|_)PASS($|_)|DATABASE_URL|_DSN$|CONNECTION_STRING)/i;

/** A URL with embedded credentials, e.g. postgres://user:pass@host/db. */
const URL_CREDENTIALS_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s@]+@/i;

/**
 * Always removed: provider-wide settings that can redirect or authenticate
 * requests, and dynamic-linker injection, which is never legitimate for an agent.
 */
const ALWAYS_REMOVED_PREFIXES = ['ANTHROPIC_', 'DYLD_INSERT_', 'LD_PRELOAD', 'LD_AUDIT'];

/**
 * Variables that make other programs load or run code (Node options, dynamic
 * linker injection, shell start-up files). Never accepted from env_passthrough:
 * config.yaml is the place an attacker would add them.
 */
const CODE_INJECTION_RE =
  /^(NODE_OPTIONS|NODE_PATH|LD_.+|DYLD_.+|BASH_ENV|ENV|PROMPT_COMMAND|PERL5OPT|PERL5LIB|RUBYOPT|PYTHONSTARTUP|PYTHONPATH|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|GIT_.+)$/;

export function looksSecretName(name: string): boolean {
  return SECRET_NAME_RE.test(name);
}

export function isCodeInjectionVar(name: string): boolean {
  return CODE_INJECTION_RE.test(name);
}

/**
 * Keep only absolute PATH entries. Empty and relative entries ("", ".",
 * "node_modules/.bin") resolve against the working directory, i.e. inside an
 * untrusted repository: `#!/usr/bin/env node` would then run the repository's
 * own "node".
 */
export function sanitizePath(path: string | undefined): string | undefined {
  if (path === undefined) return undefined;
  const seen = new Set<string>();
  return path
    .split(':')
    .filter((p) => p.startsWith('/') && !seen.has(p) && seen.add(p))
    .join(':');
}

export interface EnvOptions {
  mode: SecurityMode;
  restricted: boolean;
  passthrough: string[];
  /** Variables DevHarness sets itself (e.g. CLAUDE_CONFIG_DIR). Applied last. */
  set: Record<string, string>;
}

export interface EnvResult {
  env: Record<string, string>;
  /** Names (never values) that were withheld, for transparency. */
  withheld: string[];
}

export function buildChildEnv(parent: NodeJS.ProcessEnv, opts: EnvOptions): EnvResult {
  const env: Record<string, string> = {};
  const withheld: string[] = [];
  const allow = new Set(BASE_ALLOWLIST);
  const strict = opts.mode === 'strict' || opts.restricted;
  for (const name of opts.passthrough) {
    // In strict mode a secret-looking name can never be passed through by config,
    // and in no mode can config pass through code-loading variables.
    if (opts.mode === 'strict' && looksSecretName(name)) continue;
    if (isCodeInjectionVar(name)) continue;
    allow.add(name);
  }
  for (const [name, value] of Object.entries(parent)) {
    if (value === undefined) continue;
    if (
      AUTH_OVERRIDE_VARS.includes(name) ||
      ALWAYS_REMOVED_PREFIXES.some((p) => name.startsWith(p))
    ) {
      withheld.push(name);
      continue;
    }
    const allowed = allow.has(name) || ALLOW_PREFIXES.some((p) => name.startsWith(p));
    if (strict) {
      if (allowed) env[name] = value;
      else withheld.push(name);
    } else {
      if ((looksSecretName(name) || URL_CREDENTIALS_RE.test(value)) && !allow.has(name))
        withheld.push(name);
      else env[name] = value;
    }
  }
  if (env.PATH !== undefined) env.PATH = sanitizePath(env.PATH)!;
  for (const [k, v] of Object.entries(opts.set)) env[k] = v;
  return { env, withheld: withheld.sort() };
}
