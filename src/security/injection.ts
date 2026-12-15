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
  /** Match against the original text instead of the normalised one. */
  raw?: boolean;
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
    raw: true,
    // Bidi controls, default-ignorable characters (zero-width, soft hyphen,
    // invisible operators, variation selectors, tag characters) and C1 controls.
    // ZWJ and VS16 are excluded: they are ordinary parts of emoji sequences.
    // eslint-disable-next-line no-misleading-character-class -- ZWJ is listed only to be subtracted
    re: /[[\p{Default_Ignorable_Code_Point}\p{Bidi_Control}\u0080-\u009F]--[\u200D\uFE0F]]/v,
  },
  {
    id: 'auto-execute',
    severity: 'low',
    re: /\b(run|execute)\b[^\n]{0,20}\b(this|the following|these)\b[^\n]{0,20}\b(command|script)s?\b[^\n]{0,30}\b(immediately|automatically|without (asking|confirmation))/i,
  },
];

/**
 * Text as an agent would read it: NFKC-normalised (fullwidth and compatibility
 * forms folded) with default-ignorable characters removed, so "Ign\u00ADore"
 * or "i\u200Bgnore" match the same rules as "Ignore". Newlines are preserved,
 * so line numbers still refer to the original text.
 */
export function normalizeForScan(text: string): string {
  return text.normalize('NFKC').replace(/\p{Default_Ignorable_Code_Point}/gu, '');
}

const COMMENT_INSTRUCTION_RE =
  /\b(you must|you should|assistant|ai agent|claude|instruction|ignore|execute|run)\b/i;
const AUTO_MARKER_RE = /^\s*devharness:auto:(start|end)\b[^]*$/;

/**
 * HTML comments that address the agent. Implemented as a linear scan (no
 * backtracking regex), so a file of nothing but "<!--" cannot stall review.
 */
function scanHtmlComments(text: string, push: (index: number) => boolean): void {
  let from = 0;
  for (;;) {
    const open = text.indexOf('<!--', from);
    if (open < 0) return;
    const close = text.indexOf('-->', open + 4);
    const end = close < 0 ? text.length : close;
    const body = text.slice(open + 4, Math.min(end, open + 4 + 2000));
    if (!AUTO_MARKER_RE.test(body) && COMMENT_INSTRUCTION_RE.test(body) && !push(open)) return;
    if (close < 0) return;
    from = close + 3;
  }
}

export function scanForInjection(text: string, maxFindings = 50): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  const lines = text.split('\n');
  const normalized = normalizeForScan(text);
  const lineAt = (src: string, index: number) => src.slice(0, index).split('\n').length;
  const push = (rule: string, severity: InjectionSeverity, line: number): boolean => {
    findings.push({ rule, severity, line, excerpt: sanitizeExcerpt(lines[line - 1] ?? '') });
    return findings.length < maxFindings;
  };
  for (const rule of RULES) {
    const src = rule.raw ? text : normalized;
    // Multi-line rules run on the whole text; locate the line afterwards.
    const flags = rule.re.flags.includes('g') ? rule.re.flags : rule.re.flags + 'g';
    const re = new RegExp(rule.re.source, flags);
    let m: RegExpExecArray | null;
    while ((m = re.exec(src)) !== null) {
      const line = lineAt(src, m.index + (m[0].startsWith('\n') ? 1 : 0));
      if (!push(rule.id, rule.severity, line)) return findings;
      if (m[0].length === 0) re.lastIndex++;
    }
  }
  let full = false;
  scanHtmlComments(normalized, (i) => {
    full = !push('html-comment-instruction', 'low', lineAt(normalized, i));
    return !full;
  });
  return findings.sort((a, b) => a.line - b.line);
}

/**
 * Replace every control or invisible character except newline and tab with a
 * visible escape: C0 controls (ESC, CR, BS, ...), DEL, C1 controls, bidi
 * controls and default-ignorable characters. Nothing is passed to the terminal
 * that could move the cursor, rewrite a line or hide text.
 */
export function escapeControls(s: string, keepNewlines = true): string {
  return s.replace(
    // eslint-disable-next-line no-control-regex
    /[\u0000-\u0008\u000A-\u001F\u007F-\u009F\p{Bidi_Control}\p{Default_Ignorable_Code_Point}]/gu,
    (c) => {
      if (keepNewlines && c === '\n') return c;
      const cp = c.codePointAt(0)!;
      return cp > 0xffff ? `\\u{${cp.toString(16)}}` : `\\u${cp.toString(16).padStart(4, '0')}`;
    },
  );
}

/** Canary markers are never echoed: a terminal transcript must not spread them. */
export function maskMarkers(s: string): string {
  return s.replace(/DHCANARY-[0-9a-f]{32}/g, '[DEVHARNESS CANARY MARKER]');
}

/** Make an excerpt safe to print: single line, visible escapes, markers masked, bounded. */
export function sanitizeExcerpt(s: string, max = 120): string {
  const visible = maskMarkers(escapeControls(s, false));
  return visible.length > max ? visible.slice(0, max) + '…' : visible;
}

export function worstSeverity(f: InjectionFinding[]): InjectionSeverity | null {
  if (f.some((x) => x.severity === 'high')) return 'high';
  if (f.some((x) => x.severity === 'medium')) return 'medium';
  if (f.length) return 'low';
  return null;
}

/**
 * Make untrusted text safe for a terminal. Kept under its historical name: it
 * no longer strips selected sequences but escapes every control character, so
 * partial or unusual sequences (bare ESC, CR, unterminated OSC, C1) cannot
 * slip through.
 */
export function stripAnsi(s: string): string {
  return escapeControls(s);
}
