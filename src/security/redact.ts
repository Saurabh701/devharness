/**
 * Secret detection and redaction. Applied to everything DevHarness persists or
 * prints that may contain third-party text: handoffs, audit data, git output,
 * error messages and evidence excerpts.
 *
 * Patterns are intentionally conservative about false negatives: a false
 * positive only costs a "[REDACTED]" marker in a human-readable file.
 */

export interface SecretPattern {
  id: string;
  re: RegExp;
}

export const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'private-key-block',
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  },
  { id: 'anthropic-key', re: /\bsk-ant-[A-Za-z0-9_-]{10,}/g },
  { id: 'openai-key', re: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}/g },
  { id: 'github-token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})/g },
  { id: 'gitlab-token', re: /\bglpat-[A-Za-z0-9_-]{20,}/g },
  { id: 'slack-token', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { id: 'aws-access-key', re: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { id: 'google-api-key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { id: 'stripe-key', re: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}/g },
  { id: 'npm-token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { id: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g },
  { id: 'bearer', re: /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{16,}/gi },
  { id: 'url-credentials', re: /\b([a-z][a-z0-9+.-]*:\/\/)[^\s:/@]+:[^\s@/]+@/gi },
  {
    // KEY=value / "key": "value" assignments where the name looks sensitive
    id: 'secret-assignment',
    re: /\b([A-Za-z0-9_.-]*(?:SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH)[A-Za-z0-9_.-]*)(["']?\s*[:=]\s*["']?)([^\s"',;]{6,})/gi,
  },
];

export const REDACTED = '[REDACTED]';

export interface SecretFinding {
  pattern: string;
  line: number;
}

/** Find secret-like strings without returning their values. */
export function findSecrets(text: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  for (const { id, re } of SECRET_PATTERNS) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const line = text.slice(0, m.index).split('\n').length;
      findings.push({ pattern: id, line });
      if (m[0].length === 0) re.lastIndex++;
    }
  }
  return findings;
}

export function redact(text: string): string {
  let out = text;
  for (const { id, re } of SECRET_PATTERNS) {
    re.lastIndex = 0;
    if (id === 'secret-assignment') {
      out = out.replace(re, (_m, name: string, sep: string) => `${name}${sep}${REDACTED}`);
    } else if (id === 'bearer') {
      out = out.replace(re, (_m, word: string) => `${word} ${REDACTED}`);
    } else if (id === 'url-credentials') {
      out = out.replace(re, (_m, scheme: string) => `${scheme}${REDACTED}@`);
    } else {
      out = out.replace(re, REDACTED);
    }
  }
  return out;
}

const SENSITIVE_KEY_RE =
  /(secret|token|password|passwd|api_?key|access_?key|private|credential|auth|cookie|session_?key)/i;

/** Deep-redact a JSON-like value: sensitive keys are dropped, strings are scrubbed. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 8) return '[TRUNCATED]';
  if (typeof value === 'string') return redact(value);
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] =
        SENSITIVE_KEY_RE.test(k) && typeof v === 'string' ? REDACTED : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}
