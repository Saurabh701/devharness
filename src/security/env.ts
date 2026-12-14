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
];

const SECRET_NAME_RE =
  /(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|SESSION|COOKIE|AUTH)/i;

export function looksSecretName(name: string): boolean {
  return SECRET_NAME_RE.test(name);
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
    // In strict mode a secret-looking name can never be passed through by config.
    if (opts.mode === 'strict' && looksSecretName(name)) continue;
    allow.add(name);
  }
  for (const [name, value] of Object.entries(parent)) {
    if (value === undefined) continue;
    if (AUTH_OVERRIDE_VARS.includes(name)) {
      withheld.push(name);
      continue;
    }
    const allowed = allow.has(name) || ALLOW_PREFIXES.some((p) => name.startsWith(p));
    if (strict) {
      if (allowed) env[name] = value;
      else withheld.push(name);
    } else {
      if (looksSecretName(name) && !allow.has(name)) withheld.push(name);
      else env[name] = value;
    }
  }
  for (const [k, v] of Object.entries(opts.set)) env[k] = v;
  return { env, withheld: withheld.sort() };
}
