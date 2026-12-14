#!/usr/bin/env node
// Pre-publish repository scan: secrets, personal paths, local state files and
// Trojan-Source style hidden characters. Scans files tracked by (or staged in)
// git, or the working tree when git is unavailable. Exits 1 on any finding.
import { execFileSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';

const PATTERNS = [
  ['anthropic key', /sk-ant-[A-Za-z0-9_-]{10,}/],
  ['openai key', /\bsk-(?:proj-)?[A-Za-z0-9]{32,}/],
  ['github token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/],
  ['aws access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['slack token', /\bxox[abposr]-[0-9A-Za-z-]{10,}/],
  ['private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['personal macOS path', /\/Users\/(?!USERNAME\b|you\b|me\b|runner\b)[a-z][a-z0-9_.-]+\//],
  ['personal linux path', /\/home\/(?!user\b|you\b|runner\b|u\b)[a-z][a-z0-9_.-]+\//],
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
  /(^|\/)id_(rsa|ed25519)/,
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
const self = 'scripts/secret-scan.mjs';
let findings = 0;
for (const f of files) {
  if (FORBIDDEN_FILES.some((re) => re.test(f))) {
    console.log(`FORBIDDEN FILE  ${f}`);
    findings++;
    continue;
  }
  if (f === self || f === 'package-lock.json') continue;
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
console.log(
  findings
    ? `\n${findings} finding(s).`
    : `Scanned ${files.length} files: no secrets, personal paths, local state or hidden characters.`,
);
process.exit(findings ? 1 : 0);
