/**
 * Loads Node's built-in SQLite driver (node:sqlite). Using the built-in module
 * means DevHarness ships zero native dependencies, which shrinks the supply
 * chain attack surface. Node 22/24 still label it experimental and print a
 * one-off ExperimentalWarning; we silence exactly that warning and nothing else.
 */
import { createRequire } from 'node:module';
import type * as SqliteTypes from 'node:sqlite';

let cached: typeof SqliteTypes | undefined;

export function loadSqlite(): typeof SqliteTypes {
  if (cached) return cached;
  const original = process.emitWarning;
  process.emitWarning = function (warning: string | Error, ...rest: unknown[]) {
    const msg = typeof warning === 'string' ? warning : warning.message;
    const type = typeof rest[0] === 'string' ? rest[0] : (rest[0] as { type?: string })?.type;
    if (type === 'ExperimentalWarning' && /SQLite/i.test(msg)) return;
    return (original as (...a: unknown[]) => void).call(process, warning, ...rest);
  } as typeof process.emitWarning;
  try {
    const require = createRequire(import.meta.url);
    cached = require('node:sqlite') as typeof SqliteTypes;
  } finally {
    process.emitWarning = original;
  }
  return cached;
}

export type Database = SqliteTypes.DatabaseSync;
