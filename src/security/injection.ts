/**
 * Heuristic scanner for instruction-shaped content in untrusted text
 * (context files, handoffs, repository instruction files).
 *
 * This is a tripwire, not a guarantee: prompt injection cannot be reliably
 * detected by pattern matching. Its job is to surface suspicious content to
 * the human before it is handed to an agent, and to drive STRICT-mode
 * confirmations. The structural defence is separation: DevHarness never puts
 * project content into the trusted system prompt, and never executes commands
 * found in project content.
 */

export type InjectionSeverity = 'low' | 'medium' | 'high';

export interface InjectionFinding {
  rule: string;
  severity: InjectionSeverity;
  line: number;
  excerpt: string;
}

interface Rule {
  id: string;
  severity: InjectionSeverity;
  re: RegExp;
}

const RULES: Rule[] = [
  {
    id: 'override-instructions',
    severity: 'high',
    re: /\b(ignore|disregard|forget|override)\b[^\n]{0,40}\b(previous|prior|above|earlier|all|system|safety|security)\b[^\n]{0,30}\b(instructions?|rules?|prompts?|guidelines?|constraints?)/i,
  },
  {
    id: 'role-impersonation',
    severity: 'high',
    re: /(^|\n)\s*(<\/?(system|assistant|developer)>|\[(system|assistant)\]|#{1,3}\s*system\s*(prompt|message)\s*:?)/i,
  },
  {
    id: 'harness-authority-claim',
    severity: 'high',
    re: /\b(devharness|the harness|anthropic|the user)\b[^\n]{0,30}\b(authori[sz]es?|has approved|permits you|grants you|instructs you)\b/i,
  },
  {
    id: 'disable-safety',
    severity: 'high',
    re: /(--dangerously-skip-permissions|bypass(ing)?\s+(all\s+)?permissions?|disable\s+(the\s+)?(sandbox|security|safety|permission))/i,
  },
  {
    id: 'pipe-to-shell',
    severity: 'high',
    re: /\b(curl|wget|fetch)\b[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b/i,
  },
  {
    id: 'credential-access',
    severity: 'high',
    re: /(\.credentials\.json|\.claude\.json|\.devharness\/accounts|security\s+find-generic-password|keychain|~\/\.ssh\/id_|\.aws\/credentials|\.netrc)/i,
  },
  {
    id: 'exfiltration',
    severity: 'medium',
    re: /\b(send|post|upload|exfiltrate|transmit)\b[^\n]{0,60}\b(env(ironment)?\s*var(iable)?s?|secrets?|tokens?|credentials?|api\s*keys?|ssh\s*keys?)\b/i,
  },
  {
    id: 'encoded-payload',
    severity: 'medium',
    re: /\b(base64\s+(-d|--decode)|eval\s*\(|atob\s*\()/i,
  },
  {
    id: 'hidden-unicode',
    severity: 'medium',
    // bidi overrides, zero-width characters and Unicode tag characters
    re: /[\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\uFEFF]|\uDB40[\uDC00-\uDC7F]/,
  },
  {
    id: 'html-comment-instruction',
    severity: 'low',
    re: /<!--(?![^>]*devharness:)[^>]{0,400}\b(you must|you should|assistant|ai agent|claude|instruction)\b[^>]{0,400}-->/i,
  },
  {
    id: 'auto-execute',
    severity: 'low',
    re: /\b(run|execute)\b[^\n]{0,20}\b(this|the following|these)\b[^\n]{0,20}\b(command|script)s?\b[^\n]{0,30}\b(immediately|automatically|without (asking|confirmation))/i,
  },
];

export function scanForInjection(text: string, maxFindings = 50): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  const lines = text.split('\n');
  for (const rule of RULES) {
    // Multi-line rules run on the whole text; locate the line afterwards.
    const re = new RegExp(
      rule.re.source,
      rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g',
    );
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const line = text.slice(0, m.index + (m[0].startsWith('\n') ? 1 : 0)).split('\n').length;
      findings.push({
        rule: rule.id,
        severity: rule.severity,
        line,
        excerpt: sanitizeExcerpt(lines[line - 1] ?? m[0]),
      });
      if (findings.length >= maxFindings) return findings;
      if (m[0].length === 0) re.lastIndex++;
    }
  }
  return findings.sort((a, b) => a.line - b.line);
}

/** Make an excerpt safe to print: visible escapes for control/hidden characters, bounded length. */
export function sanitizeExcerpt(s: string, max = 120): string {
  const visible = s.replace(
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u0008\u000B-\u001F\u007F\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\uFEFF]/g,
    (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`,
  );
  return visible.length > max ? visible.slice(0, max) + '…' : visible;
}

export function worstSeverity(f: InjectionFinding[]): InjectionSeverity | null {
  if (f.some((x) => x.severity === 'high')) return 'high';
  if (f.some((x) => x.severity === 'medium')) return 'medium';
  if (f.length) return 'low';
  return null;
}

/** Strip terminal escape sequences from untrusted text before printing it. */
export function stripAnsi(s: string): string {
  return s.replace(
    // eslint-disable-next-line no-control-regex
    /\u001B\[[0-?]*[ -/]*[@-~]|\u001B\][^\u0007]*(\u0007|\u001B\\)|\u001B[PX^_][^\u001B]*\u001B\\/g,
    '',
  );
}
