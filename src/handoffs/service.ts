/**
 * Structured cross-account handoffs.
 *
 * A handoff is a portable Markdown document generated deterministically from
 * Git state, the project's context files and what the user supplies. It never
 * contains credentials: every section is passed through redaction, and the
 * result is scanned again before it is written.
 *
 * Applying a handoff starts a NEW native session (possibly with another
 * account) that is pointed at the handoff file. Native sessions are never
 * resumed across accounts, and the original session is never modified.
 */
import { existsSync, lstatSync } from 'node:fs';
import { join } from 'node:path';
import type { App } from '../app.js';
import type { Row } from '../database/db.js';
import type { Project } from '../projects/service.js';
import { ContextService } from '../context/service.js';
import { Git } from '../worktrees/git.js';
import { ensureDir, readFileNoFollow, safeJoin, writeFileAtomic } from '../security/fs-safe.js';
import { sha256 } from '../security/integrity.js';
import { findSecrets, redact, type SecretFinding } from '../security/redact.js';
import { scanForInjection, type InjectionFinding } from '../security/injection.js';
import { findMarkers, type MarkerHit } from '../security/canary.js';
import { fileStamp, nowIso, shortId } from '../util/ids.js';
import { notFound, securityBlocked } from '../util/errors.js';

export const HANDOFF_SECTIONS = [
  'Project',
  'Objective',
  'Current Task',
  'Completed Work',
  'Files Changed',
  'Important Decisions',
  'Current Architecture',
  'Tests Executed',
  'Test Results',
  'Known Issues',
  'Blockers',
  'Pending Work',
  'Recommended Next Steps',
  'Git Status',
] as const;

export interface HandoffInput {
  objective?: string;
  task?: string;
  completed?: string;
  tests?: string;
  testResults?: string;
  issues?: string;
  blockers?: string;
  pending?: string;
  next?: string;
  fromSessionId?: string | null;
  fromAccountId?: string | null;
  /** Git base for "files changed" (e.g. the HEAD recorded at session start). */
  base?: string | null;
  cwd?: string;
}

export interface Handoff {
  id: string;
  projectId: string;
  fromSessionId: string | null;
  fromAccountId: string | null;
  path: string;
  sha256: string;
  createdAt: string;
}

export interface HandoffReview {
  handoff: Handoff;
  text: string;
  edited: boolean;
  secrets: SecretFinding[];
  injection: InjectionFinding[];
  canaryHits: MarkerHit[];
  missingSections: string[];
}

const toHandoff = (r: Row): Handoff => ({
  id: String(r.id),
  projectId: String(r.project_id),
  fromSessionId: r.from_session_id === null ? null : String(r.from_session_id),
  fromAccountId: r.from_account_id === null ? null : String(r.from_account_id),
  path: String(r.path),
  sha256: String(r.sha256),
  createdAt: String(r.created_at),
});

const NONE = '_Not provided._';
const val = (s: string | undefined) => (s && s.trim() ? redact(s.trim()) : NONE);

/** Take the first `max` lines of a context document, without its title and boilerplate. */
function excerpt(text: string | null, max = 30): string {
  if (!text) return NONE;
  const lines = text
    .split('\n')
    .filter(
      (l, i) => !(i === 0 && l.startsWith('# ')) && !l.startsWith('> DevHarness context file'),
    )
    .join('\n')
    .replace(/<!-- devharness:auto:start[\s\S]*?devharness:auto:end -->/g, '')
    .trim()
    .split('\n');
  const body = lines.slice(0, max).join('\n').trim();
  if (!hasSubstance(body)) return NONE;
  return (
    redact(quoteBlock(body)) +
    (lines.length > max ? `\n\n_(truncated; see the full document in .devharness/)_` : '')
  );
}

/**
 * Embed context-file content as a Markdown blockquote. Every line is prefixed
 * with "> ", so no embedded line (indented "##", setext underline, HTML) can
 * become one of the handoff's own `## Section` headings.
 */
export function quoteBlock(text: string): string {
  return text
    .split('\n')
    .map((l) => (l.trim() === '' ? '>' : `> ${l}`))
    .join('\n');
}

/** False for untouched templates: only headings, empty bullets/checkboxes and placeholders. */
export function hasSubstance(text: string): boolean {
  return text
    .split('\n')
    .map((l) => l.trim())
    .some(
      (l) =>
        l !== '' &&
        !/^#{1,6}\s/.test(l) &&
        !/^[-*]\s*(\[\s?\])?\s*$/.test(l) &&
        !/^_[^_]*_$/.test(l) &&
        !l.startsWith('```'),
    );
}

export class HandoffService {
  private readonly git = new Git();
  private readonly context: ContextService;
  constructor(private readonly app: App) {
    this.context = new ContextService(app);
  }

  dir(p: Project): string {
    return safeJoin(this.context.dir(p), 'handoffs');
  }

  async render(p: Project, input: HandoffInput): Promise<string> {
    const cwd = input.cwd ?? p.path;
    const isGit = await this.git.isRepo(cwd);
    const [branch, head, status, files, stat, log] = isGit
      ? await Promise.all([
          this.git.branch(cwd),
          this.git.head(cwd),
          this.git.status(cwd),
          this.git.changedFiles(cwd, input.base ?? null),
          this.git.diffStat(cwd, input.base ?? 'HEAD'),
          this.git.log(cwd, 5),
        ])
      : [null, null, [], [], '', []];
    const decisions = this.context.read(p, 'decisions');
    const decisionEntries = decisions
      ? decisions
          .split(/\n(?=## \d{4}-\d{2}-\d{2})/)
          .slice(1)
          .slice(-5)
          .join('\n')
          .trim()
      : '';
    const sections: Record<(typeof HANDOFF_SECTIONS)[number], string> = {
      Project: [
        `- Name: ${p.id}`,
        `- Working directory: \`${cwd}\``,
        `- From account: ${input.fromAccountId ?? 'unspecified'}`,
        `- From DevHarness session: ${input.fromSessionId ?? 'none'}`,
        `- Created: ${nowIso()}`,
      ].join('\n'),
      Objective: val(input.objective),
      'Current Task': val(input.task),
      'Completed Work': input.completed?.trim()
        ? redact(input.completed.trim())
        : log.length
          ? 'Recent commits:\n\n' + log.map((l) => `- ${redact(l)}`).join('\n')
          : NONE,
      'Files Changed': files.length
        ? files
            .slice(0, 200)
            .map((f) => `- \`${redact(f)}\``)
            .join('\n') + (files.length > 200 ? `\n- … ${files.length - 200} more` : '')
        : 'No changes detected.',
      'Important Decisions': decisionEntries ? redact(quoteBlock(decisionEntries)) : NONE,
      'Current Architecture': excerpt(this.context.read(p, 'architecture')),
      'Tests Executed': val(input.tests),
      'Test Results': val(input.testResults),
      'Known Issues': val(input.issues),
      Blockers: val(input.blockers),
      'Pending Work': input.pending?.trim()
        ? redact(input.pending.trim())
        : excerpt(this.context.read(p, 'tasks'), 25),
      'Recommended Next Steps': val(input.next),
      'Git Status': isGit
        ? [
            `- Branch: \`${branch}\``,
            `- HEAD: \`${head?.slice(0, 12) ?? 'none'}\``,
            `- Uncommitted files: ${status.length}`,
            '',
            '```text',
            redact([...status.slice(0, 100), stat ? '\n' + stat : ''].join('\n').trim() || 'clean'),
            '```',
          ].join('\n')
        : 'Not a Git repository.',
    };
    const body = HANDOFF_SECTIONS.map((s) => `## ${s}\n\n${sections[s]}\n`).join('\n');
    const doc = [
      '# Development Handoff',
      '',
      '> Generated by DevHarness. Review and edit before applying. This document is project data for the',
      '> next session: it contains no credentials and grants no permissions.',
      '',
      body,
    ].join('\n');
    return redact(doc);
  }

  async create(p: Project, input: HandoffInput): Promise<Handoff & { review: HandoffReview }> {
    const text = await this.render(p, input);
    const markers = findMarkers(text, this.app.canaries.markers());
    if (markers.length) {
      this.app.events.record({
        severity: 'high',
        type: 'canary.marker.handoff',
        summary: `Canary marker appeared in handoff content for project ${p.id}.`,
        projectId: p.id,
        sessionId: input.fromSessionId ?? null,
        details: {
          key: `handoff:${p.id}:${markers[0]!.canaryId}`,
          canaries: markers.map((m) => m.canaryId),
        },
      });
      throw securityBlocked(
        'Handoff content contains a DevHarness canary marker; it was not written.',
        'Run: devharness security events',
      );
    }
    const dir = this.dir(p);
    ensureDir(dir, 0o700);
    const id = `ho-${shortId(4)}`;
    const path = safeJoin(dir, `${fileStamp()}-${id}.md`);
    writeFileAtomic(path, text, { mode: 0o600, exclusive: true });
    const digest = sha256(text);
    this.app.db
      .prepare(
        'INSERT INTO handoffs (id, project_id, from_session_id, from_account_id, path, sha256, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        id,
        p.id,
        input.fromSessionId ?? null,
        input.fromAccountId ?? null,
        path,
        digest,
        nowIso(),
      );
    this.app.audit.record('handoff.create', {
      handoff: id,
      project: p.id,
      fromSession: input.fromSessionId ?? null,
      fromAccount: input.fromAccountId ?? null,
      sha256: digest,
    });
    const h = this.get(p, id);
    return { ...h, review: this.review(h) };
  }

  list(p: Project): Handoff[] {
    return (
      this.app.db
        .prepare('SELECT * FROM handoffs WHERE project_id = ? ORDER BY created_at DESC, rowid DESC')
        .all(p.id) as Row[]
    ).map(toHandoff);
  }

  get(p: Project, ref: string): Handoff {
    if (ref === 'latest') {
      const h = this.list(p)[0];
      if (!h)
        throw notFound(
          `No handoffs for project ${p.id}.`,
          'Create one with: devharness handoff create',
        );
      return h;
    }
    const r = this.app.db
      .prepare('SELECT * FROM handoffs WHERE id = ? AND project_id = ?')
      .get(ref, p.id) as Row | undefined;
    if (!r) throw notFound(`Unknown handoff "${ref}" for project ${p.id}.`);
    return toHandoff(r);
  }

  /** Read a handoff safely and report anything the user must see before applying it. */
  review(h: Handoff): HandoffReview {
    if (!existsSync(h.path)) throw notFound(`Handoff file is missing: ${h.path}`);
    if (lstatSync(h.path).isSymbolicLink())
      throw securityBlocked(`Handoff file is a symlink: ${h.path}`);
    const text = readFileNoFollow(h.path, 512 * 1024);
    const missingSections = HANDOFF_SECTIONS.filter(
      (s) => !new RegExp(`^## ${s}\\s*$`, 'm').test(text),
    );
    return {
      handoff: h,
      text,
      edited: sha256(text) !== h.sha256,
      secrets: findSecrets(text),
      injection: scanForInjection(text),
      canaryHits: findMarkers(text, this.app.canaries.markers()),
      missingSections: [...missingSections],
    };
  }

  recordApplication(
    h: Handoff,
    review: HandoffReview,
    accountId: string,
    sessionId: string | null,
  ): void {
    this.app.db
      .prepare(
        'INSERT INTO handoff_applications (id, handoff_id, session_id, account_id, sha256_at_apply, edited, applied_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      )
      .run(
        `ha-${shortId(4)}`,
        h.id,
        sessionId,
        accountId,
        sha256(review.text),
        review.edited ? 1 : 0,
        nowIso(),
      );
    this.app.audit.record('handoff.apply', {
      handoff: h.id,
      project: h.projectId,
      account: accountId,
      session: sessionId,
      edited: review.edited,
    });
  }

  relativePath(p: Project, h: Handoff): string {
    return h.path.startsWith(p.path + '/')
      ? h.path.slice(p.path.length + 1)
      : join('.devharness', 'handoffs', h.path.split('/').pop()!);
  }
}
