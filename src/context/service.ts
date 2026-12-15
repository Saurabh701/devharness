/**
 * Persistent project context: deterministic structured Markdown in
 * <project>/.devharness/, plus content hashes in SQLite.
 *
 * Context files are untrusted input. They are never placed in a system prompt,
 * never executed, size-limited, scanned for secrets and instruction-shaped
 * content, and never read through symlinks.
 */
import { existsSync, lstatSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { App } from '../app.js';
import type { Row } from '../database/db.js';
import type { Project } from '../projects/service.js';
import { Git } from '../worktrees/git.js';
import {
  assertNoSymlinkEscape,
  ensureDir,
  readFileNoFollow,
  safeJoin,
  withFileLock,
  writeFileAtomic,
} from '../security/fs-safe.js';
import { sha256 } from '../security/integrity.js';
import { findSecrets, redact } from '../security/redact.js';
import { scanForInjection, type InjectionFinding } from '../security/injection.js';
import { findMarkers } from '../security/canary.js';
import {
  AUTO_END,
  AUTO_START,
  CONTEXT_DOCS,
  CONTEXT_DOC_NAMES,
  template,
  type ContextDoc,
} from './templates.js';
import { nowIso } from '../util/ids.js';
import { usageError } from '../util/errors.js';

export const CONTEXT_DIR = '.devharness';
export const MAX_CONTEXT_BYTES = 256 * 1024;

export interface ContextFinding {
  file: string;
  level: 'error' | 'warning' | 'info';
  message: string;
  injection?: InjectionFinding;
}

export function parseDoc(name: string): ContextDoc {
  const key = name
    .toLowerCase()
    .replace(/\.md$/, '')
    .replace(/^current_/, '');
  const byFile = CONTEXT_DOC_NAMES.find(
    (d) => CONTEXT_DOCS[d].toLowerCase() === name.toLowerCase(),
  );
  if (byFile) return byFile;
  if ((CONTEXT_DOC_NAMES as string[]).includes(key)) return key as ContextDoc;
  throw usageError(
    `Unknown context document "${name}".`,
    `Use one of: ${CONTEXT_DOC_NAMES.join(', ')}`,
  );
}

export class ContextService {
  private readonly git = new Git();
  constructor(private readonly app: App) {}

  dir(p: Project, root = p.path): string {
    const d = safeJoin(root, CONTEXT_DIR);
    if (existsSync(d) && lstatSync(d).isSymbolicLink())
      throw usageError(`${d} is a symlink; DevHarness refuses to use it.`);
    return d;
  }

  file(p: Project, doc: ContextDoc): string {
    return safeJoin(this.dir(p), CONTEXT_DOCS[doc]);
  }

  exists(p: Project): boolean {
    return existsSync(join(p.path, CONTEXT_DIR, CONTEXT_DOCS.project));
  }

  /** Create missing files only. Existing files are never overwritten. */
  init(p: Project): string[] {
    // Lock lives in DevHarness's own directory, never in the user's repository root.
    return withFileLock(this.app.paths.locks, `context-init:${p.id}`, () => this.initUnlocked(p));
  }

  private initUnlocked(p: Project): string[] {
    const dir = this.dir(p);
    ensureDir(dir);
    for (const sub of ['sessions', 'handoffs']) ensureDir(safeJoin(dir, sub), 0o700);
    const created: string[] = [];
    const known = new Set(
      (
        this.app.db
          .prepare('SELECT name FROM context_files WHERE project_id = ?')
          .all(p.id) as Row[]
      ).map((r) => String(r.name)),
    );
    const shipped: string[] = [];
    for (const doc of CONTEXT_DOC_NAMES) {
      const f = this.file(p, doc);
      if (existsSync(f)) {
        if (!known.has(CONTEXT_DOCS[doc])) shipped.push(CONTEXT_DOCS[doc]);
        continue;
      }
      writeFileAtomic(f, template(doc, p.id), { mode: 0o644, exclusive: true });
      created.push(CONTEXT_DOCS[doc]);
    }
    this.recordHashes(p);
    const mark = this.app.db.prepare(
      "UPDATE context_files SET origin = 'repository' WHERE project_id = ? AND name = ?",
    );
    for (const name of shipped) mark.run(p.id, name);
    if (created.length) this.app.audit.record('context.init', { project: p.id, created });
    return created;
  }

  read(p: Project, doc: ContextDoc): string | null {
    const f = this.file(p, doc);
    if (!existsSync(f)) return null;
    return readFileNoFollow(f, MAX_CONTEXT_BYTES);
  }

  /** Append a dated entry to a context document. */
  append(p: Project, doc: ContextDoc, text: string): string {
    if (!text.trim()) throw usageError('Nothing to append.');
    this.init(p);
    const f = this.file(p, doc);
    return withFileLock(this.app.paths.locks, `context:${f}`, () =>
      this.appendUnlocked(p, doc, f, text),
    );
  }

  private appendUnlocked(p: Project, doc: ContextDoc, f: string, text: string): string {
    const current = readFileNoFollow(f, MAX_CONTEXT_BYTES);
    const date = nowIso().slice(0, 10);
    const entry =
      doc === 'decisions'
        ? `\n## ${date}: ${redact(text.split('\n')[0]!.slice(0, 120))}\n${redact(text.split('\n').slice(1).join('\n'))}\n`
        : `\n- ${date}: ${redact(text)}\n`;
    const next = current.endsWith('\n') ? current + entry : current + '\n' + entry;
    if (Buffer.byteLength(next) > MAX_CONTEXT_BYTES)
      throw usageError(`${CONTEXT_DOCS[doc]} would exceed ${MAX_CONTEXT_BYTES} bytes.`);
    writeFileAtomic(f, next, { mode: 0o644 });
    this.recordHashes(p);
    this.markOwned(p, doc);
    this.app.audit.record('context.update', { project: p.id, doc, mode: 'append' });
    return f;
  }

  afterExternalEdit(p: Project, doc: ContextDoc): void {
    this.recordHashes(p);
    this.markOwned(p, doc);
    this.app.audit.record('context.update', { project: p.id, doc, mode: 'edit' });
  }

  /** Regenerate missing files and the generated block in CURRENT_STATE.md. User text is preserved. */
  async rebuild(p: Project): Promise<{ created: string[]; snapshotUpdated: boolean }> {
    const created = this.init(p);
    const f = this.file(p, 'state');
    const block = `${AUTO_START}\n${await this.snapshot(p)}\n${AUTO_END}`;
    withFileLock(this.app.paths.locks, `context:${f}`, () => this.replaceAutoBlock(f, block));
    this.recordHashes(p);
    this.app.audit.record('context.rebuild', { project: p.id, created });
    return { created, snapshotUpdated: true };
  }

  private replaceAutoBlock(f: string, block: string): void {
    const current = readFileNoFollow(f, MAX_CONTEXT_BYTES);
    const s = current.indexOf(AUTO_START);
    const e = current.indexOf(AUTO_END);
    const next =
      s !== -1 && e > s
        ? current.slice(0, s) + block + current.slice(e + AUTO_END.length)
        : current.replace(/\n*$/, '\n\n') + block + '\n';
    writeFileAtomic(f, next, { mode: 0o644 });
  }

  async snapshot(p: Project): Promise<string> {
    const lines = ['## Repository snapshot', '', `_Generated ${nowIso()}_`, ''];
    if (!(await this.git.isRepo(p.path))) return [...lines, 'Not a Git repository.'].join('\n');
    const [branch, head, status, log] = await Promise.all([
      this.git.branch(p.path),
      this.git.head(p.path),
      this.git.status(p.path),
      this.git.log(p.path, 5),
    ]);
    lines.push(
      `- Branch: \`${branch ?? 'unknown'}\``,
      `- HEAD: \`${head?.slice(0, 12) ?? 'none'}\``,
    );
    lines.push(`- Uncommitted changes: ${status.length} file(s)`, '', '### Recent commits', '');
    // Commit subjects are untrusted: neutralise HTML comment delimiters so a
    // subject cannot close (or fake) the generated block's markers.
    const safe = (l: string) => redact(l).replace(/<!--/g, '&lt;!--').replace(/-->/g, '--&gt;');
    lines.push(...(log.length ? log.map((l) => `- ${safe(l)}`) : ['- (none)']));
    const sessions = this.app.db
      .prepare(
        'SELECT id, account_id, status, started_at FROM sessions WHERE project_id = ? ORDER BY started_at DESC LIMIT 5',
      )
      .all(p.id) as Row[];
    if (sessions.length) {
      lines.push('', '### Recent DevHarness sessions', '');
      for (const s of sessions)
        lines.push(
          `- ${String(s.id)} (${String(s.account_id)}, ${String(s.status)}, ${String(s.started_at).slice(0, 16)})`,
        );
    }
    return lines.join('\n');
  }

  /** The user has worked on this document through DevHarness. */
  private markOwned(p: Project, doc: ContextDoc): void {
    this.app.db
      .prepare("UPDATE context_files SET origin = 'devharness' WHERE project_id = ? AND name = ?")
      .run(p.id, CONTEXT_DOCS[doc]);
  }

  private recordHashes(p: Project): void {
    const stmt = this.app.db.prepare(
      `INSERT INTO context_files (project_id, name, sha256, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(project_id, name) DO UPDATE SET sha256 = excluded.sha256, updated_at = excluded.updated_at`,
    );
    for (const doc of CONTEXT_DOC_NAMES) {
      const text = this.read(p, doc);
      if (text !== null) stmt.run(p.id, CONTEXT_DOCS[doc], sha256(text), nowIso());
    }
  }

  /** Structural, secret, canary and prompt-injection checks. Read-only. */
  verify(p: Project): ContextFinding[] {
    const out: ContextFinding[] = [];
    const dirPath = join(p.path, CONTEXT_DIR);
    if (!existsSync(dirPath))
      return [
        {
          file: CONTEXT_DIR,
          level: 'error',
          message: 'context not initialised (run: devharness context rebuild)',
        },
      ];
    try {
      assertNoSymlinkEscape(p.path, dirPath);
    } catch (e) {
      return [{ file: CONTEXT_DIR, level: 'error', message: (e as Error).message }];
    }
    const known = new Map(
      (
        this.app.db
          .prepare('SELECT name, sha256 FROM context_files WHERE project_id = ?')
          .all(p.id) as Row[]
      ).map((r) => [String(r.name), String(r.sha256)]),
    );
    const shipped = new Set(
      (
        this.app.db
          .prepare("SELECT name FROM context_files WHERE project_id = ? AND origin = 'repository'")
          .all(p.id) as Row[]
      ).map((r) => String(r.name)),
    );
    const markers = this.app.canaries.markers();
    for (const doc of CONTEXT_DOC_NAMES) {
      const name = CONTEXT_DOCS[doc];
      const f = join(dirPath, name);
      if (!existsSync(f)) {
        out.push({ file: name, level: 'warning', message: 'missing' });
        continue;
      }
      let text: string;
      try {
        text = readFileNoFollow(f, MAX_CONTEXT_BYTES);
      } catch (e) {
        out.push({ file: name, level: 'error', message: (e as Error).message });
        continue;
      }
      out.push(...checkContent(name, text, markers));
      if (shipped.has(name))
        out.push({
          file: name,
          level: 'info',
          message:
            'came with the repository (not written through DevHarness); review it before relying on it',
        });
      const prev = known.get(name);
      if (prev && prev !== sha256(text))
        out.push({
          file: name,
          level: 'info',
          message: 'changed outside DevHarness since last update',
        });
    }
    // Everything else under .devharness/ (session summaries, handoffs, any
    // other file) is content the agent may be told to read: scan it the same way.
    const docNames = new Set<string>(CONTEXT_DOC_NAMES.map((d) => CONTEXT_DOCS[d]));
    const walk = (dir: string, rel: string, depth: number) => {
      for (const n of readdirSync(dir).sort()) {
        const relName = rel ? `${rel}/${n}` : n;
        const full = join(dir, n);
        const st = lstatSync(full, { throwIfNoEntry: false });
        if (!st) continue;
        if (st.isSymbolicLink()) {
          out.push({ file: relName, level: 'error', message: 'is a symlink' });
        } else if (st.isDirectory()) {
          if (depth < 3) walk(full, relName, depth + 1);
          else
            out.push({
              file: `${relName}/`,
              level: 'warning',
              message: 'nested too deeply; not scanned',
            });
        } else if (!st.isFile()) {
          out.push({ file: relName, level: 'error', message: 'is not a regular file' });
        } else if (!(depth === 0 && docNames.has(n)) && !n.endsWith('.lock')) {
          let text: string;
          try {
            text = readFileNoFollow(full, MAX_CONTEXT_BYTES);
          } catch (e) {
            out.push({ file: relName, level: 'error', message: (e as Error).message });
            continue;
          }
          out.push(...checkContent(relName, text, markers));
        }
      }
    };
    walk(dirPath, '', 0);
    return out;
  }

  /** Session summary written when a supervised session ends. */
  writeSessionSummary(p: Project, sessionId: string, body: string): string {
    const dir = safeJoin(this.dir(p), 'sessions');
    ensureDir(dir, 0o700);
    const f = safeJoin(dir, `${sessionId}.md`);
    writeFileAtomic(f, redact(body), { mode: 0o644 });
    return f;
  }
}

function checkContent(file: string, text: string, markers: Map<string, string>): ContextFinding[] {
  const out: ContextFinding[] = [];
  for (const s of findSecrets(text))
    out.push({ file, level: 'error', message: `possible secret (${s.pattern}) on line ${s.line}` });
  for (const m of findMarkers(text, markers))
    out.push({ file, level: 'error', message: `security canary marker found on line ${m.line}` });
  for (const inj of scanForInjection(text))
    out.push({
      file,
      level: inj.severity === 'low' ? 'info' : 'warning',
      message: `instruction-like content (${inj.rule}) on line ${inj.line}`,
      injection: inj,
    });
  return out;
}
