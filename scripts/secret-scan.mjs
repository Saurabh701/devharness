#!/usr/bin/env node
// Pre-publish repository scan: secrets, personal paths, local state files and
// Trojan-Source style hidden characters. Scans the files tracked by (or staged
// in) git AND every commit in the history (added lines and file names), since a
// secret removed in a later commit is still published by a push. Exits 1 on any
// finding. The patterns below are written so that this file does not match
// itself, so it is scanned like any other file.
import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';

const PATTERNS = [
  ['anthropic key', /sk-ant-[A-Za-z0-9_-]{10,}/],
  ['openai key', /\bsk-(?:proj-)?[A-Za-z0-9]{32,}/],
  ['github token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/],
  ['aws access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['slack token', /\bxox[abposr]-[0-9A-Za-z-]{10,}/],
  ['private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['personal macOS path', /\/Users\/(?!(?:USERNAME|you|me|runner|Shared)\b)[A-Za-z][\w.-]*/],
  ['personal linux path', /\/home\/(?!(?:user|you|runner|u)\b)[A-Za-z][\w.-]*/],
  ['hidden bidi/zero-width character', /[\u202A-\u202E\u2066-\u2069\u200B-\u200D\u2060\uFEFF]/],
];
const FORBIDDEN_FILES = [
  /(^|\/)\.env(\.|$)/,
  /\.db$/,
  /\.sqlite3?$/,
  /(^|\/)\.credentials\.json$/,
  /(^|\/)\.claude\.json$/,
  /(^|\/)audit.*\.jsonl$/,
  /(^|\/)\.devharness\//,
  /\.pem$/,
  /\.key$/,
  /\.p12$/,
  /\.pfx$/,
  /(^|\/)\.npmrc$/,
  /\.(db|sqlite3?)-(wal|shm|journal)$/,
  /(^|\/)logs\//,
  /(^|\/)\.claude\//,
  /(^|\/)id_(rsa|ed25519|ecdsa|dsa)/,
];

let files;
try {
  files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], {
    encoding: 'utf8',
  })
    .split('\n')
    .filter(Boolean);
} catch {
  console.error('git not available; run from a git checkout');
  process.exit(2);
}
let findings = 0;
for (const f of files) {
  if (FORBIDDEN_FILES.some((re) => re.test(f))) {
    console.log(`FORBIDDEN FILE  ${f}`);
    findings++;
    continue;
  }
  let st;
  try {
    st = statSync(f);
  } catch {
    continue;
  }
  if (!st.isFile() || st.size > 2_000_000) continue;
  const text = readFileSync(f, 'utf8');
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    for (const [name, re] of PATTERNS) {
      if (re.test(line)) {
        console.log(`${name.padEnd(34)} ${f}:${i + 1}`);
        findings++;
      }
    }
  });
}
// History: every file name ever committed, and every added line.
let commits = 0;
const git = (args) => execFileSync('git', args, { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
let hasHistory = true;
try {
  git(['rev-parse', '--verify', '--quiet', 'HEAD']);
} catch {
  hasHistory = false;
}
if (hasHistory) {
  commits = Number(git(['rev-list', '--all', '--count']).trim());
  const names = new Set(
    git(['log', '--all', '--name-only', '--format=', '--no-renames']).split('\n').filter(Boolean),
  );
  for (const f of names) {
    if (FORBIDDEN_FILES.some((re) => re.test(f))) {
      console.log(`FORBIDDEN FILE IN HISTORY  ${f}`);
      findings++;
    }
  }
  let commit = '';
  let file = '';
  const log = git([
    '-c',
    'core.pager=cat',
    'log',
    '--all',
    '-p',
    '--no-color',
    '--no-ext-diff',
    '--no-textconv',
    '--format=commit %H',
  ]);
  for (const line of log.split('\n')) {
    if (line.startsWith('commit ')) commit = line.slice(7, 19);
    else if (line.startsWith('+++ b/')) file = line.slice(6);
    else if (line.startsWith('+') && !line.startsWith('+++')) {
      for (const [name, re] of PATTERNS) {
        if (re.test(line)) {
          console.log(`${name.padEnd(34)} history ${commit} ${file}`);
          findings++;
        }
      }
    }
  }
}

console.log(
  findings
    ? `\n${findings} finding(s).`
    : `Scanned ${files.length} files and ${commits} commit(s): no secrets, personal paths, local state or hidden characters.`,
);
process.exit(findings ? 1 : 0);
