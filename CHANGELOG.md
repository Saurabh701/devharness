# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - Unreleased

### Added

- Account profiles backed by native `CLAUDE_CONFIG_DIR` directories; official
  login/logout; safe auth status (five whitelisted fields); priorities as
  suggestions only.
- Project registry with path canonicalisation, dangerous-path refusal,
  preferred accounts and repository agent-settings trust (hash-pinned).
- Supervised sessions: concurrent, PID + start-time identity, status/exit
  tracking, signal forwarding, orphan prevention, reconciliation, session
  summaries, same-account native resume via documented `--session-id`/`--resume`.
- Context engine: six structured Markdown documents, append/edit, rebuild with
  generated repository snapshot, verification (symlinks, secrets, canary
  markers, instruction-like content).
- Structured cross-account handoffs: deterministic 14-section documents,
  redaction, review/edit loop, application as a new native session.
- Git worktree management with branch protection and safe removal.
- Security: STRICT (default) and STANDARD modes, environment allowlist,
  canary tripwires with live transcript monitoring and agent pause, HMAC
  integrity manifest with build-aware upgrade handling, hash-chained audit log
  with export, security events with evidence preservation and acknowledgement,
  database corruption recovery, prompt-injection tripwire.
- Ink terminal dashboard.
- Repository secret/hidden-character scan, CI workflow, Dependabot.

### Security

Fixes from a full pre-release security review (four independent reviewers;
every finding verified and covered by a regression test):

- Config changes can no longer accept modified application code into the
  integrity baseline; `build-info.json` and `package.json` are hashed and a
  changed build id no longer hides findings.
- The effective security mode comes from the authenticated baseline: editing
  `config.yaml` cannot lower it, and `init` no longer recreates a deleted
  baseline.
- Sensitive operations are refused from inside agent sessions; in STRICT a
  paused agent resumes only by typing `resume` at its own terminal.
- Pausing, resuming and stopping act on the agent's whole process tree, and a
  pause that is undone behind your back is re-applied and reported.
- Program-valued keys in a repository's `.git/config` (filters, textconv,
  drivers, signature programs) are neutralised on every git call.
- Untrusted text is printed with all control characters escaped; canary
  markers are masked everywhere, including JSON output.
- The injection tripwire normalises text first and no longer has quadratic
  behaviour on HTML comments; all files under `.devharness/` are scanned;
  handoffs quote embedded context.
- Locks moved out of repositories; audit log gains a keyed head checkpoint
  and row-level comparison; database recovery only on definite corruption.
- Agent `PATH` keeps only absolute entries; code-loading variables cannot be
  passed through config; `git` and `$EDITOR` binaries are validated.
- Transcript scanning covers subagent transcripts and decoy folders and reads
  to end of file; monitor failures raise an event instead of crashing.
- The dashboard no longer starts a session with the default account unless you
  picked it; `R` resumes only within the selected project.
- A handoff is re-verified against the reviewed text right before launch;
  changes to an account's hooks/helpers/env during a session raise an event.
- File reads and mode changes go through no-follow descriptors; evidence is
  copied the same way; macOS `/private` aliases and other system roots cannot
  be projects.
- Redaction covers `*_PASS`, Basic auth and quoted values with spaces, no
  longer redacts names like `AUTHOR` or `token_count`, and is linear-time.
- Commit subjects cannot corrupt the generated context snapshot; context files
  shipped with a repository are reported as such.
- Release scan also checks git history; CI actions are pinned to commit SHAs;
  minimum Node is 22.16; `storage.*` config values that would be ignored are
  rejected.
