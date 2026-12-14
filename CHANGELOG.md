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
