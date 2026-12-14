import { randomBytes, randomUUID } from 'node:crypto';
import { usageError } from './errors.js';

/** Identifiers for accounts, projects and worktrees: lowercase slug, 1-64 chars. */
export const SLUG_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function assertSlug(value: string, what: string): string {
  if (!SLUG_RE.test(value) || value.includes('..')) {
    throw usageError(
      `Invalid ${what} "${value}".`,
      `Use 1-64 characters: lowercase letters, digits, ".", "_" or "-", starting with a letter or digit.`,
    );
  }
  return value;
}

/** Turn arbitrary text (e.g. a directory name) into a slug candidate. */
export function slugify(value: string): string {
  const s = value
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/\.{2,}/g, '.')
    .replace(/^[^a-z0-9]+/, '')
    .replace(/-+$/, '')
    .slice(0, 64);
  return s || 'project';
}

export const shortId = (bytes = 4): string => randomBytes(bytes).toString('hex');
export const uuid = (): string => randomUUID();
export const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const nowIso = (): string => new Date().toISOString();
export const fileStamp = (d = new Date()): string =>
  d.toISOString().replace(/[-:]/g, '').replace(/\..+$/, '').replace('T', '-');
