# Threat model

Scope: DevHarness 0.1 running as a normal (non-root) user on a single-user
macOS or Linux workstation, launching official Claude Code binaries.

## Assets

| Asset                                | Where                                                                     | Why it matters                                          |
| ------------------------------------ | ------------------------------------------------------------------------- | ------------------------------------------------------- |
| Account authentication material      | `~/.devharness/accounts/<id>/` and the OS keychain (owned by Claude Code) | Full use of a paid subscription                         |
| Source code                          | registered project directories                                            | Confidentiality and integrity of the user's work        |
| Project context and handoffs         | `<project>/.devharness/`                                                  | Steers future agent sessions                            |
| Session history (native transcripts) | `accounts/<id>/projects/*.jsonl` (owned by Claude Code)                   | May contain code and secrets typed into sessions        |
| DevHarness database                  | `data/devharness.db`                                                      | Session/project metadata, audit mirror, security events |
| Configuration                        | `config.yaml`                                                             | Security mode and floors                                |
| Audit trail and evidence             | `logs/audit.jsonl`, `security/evidence/`                                  | Incident reconstruction                                 |
| Git repositories and branches        | projects, worktrees                                                       | Uncommitted work can be lost                            |
| Environment variables                | parent shell                                                              | Often hold API keys and tokens                          |

## Trust boundaries

```text
 ┌──────────── trusted ────────────┐
 │ the user at the terminal         │
 │ DevHarness code + config.yaml    │──(argv array, allowlisted env)──► claude (official binary)
 │ TRUSTED_SYSTEM_APPEND            │                                      │  semi-trusted:
 └──────────────────────────────────┘                                      │  behaviour driven by
        ▲ reads (untrusted)                                                │  untrusted inputs
        │                                                                  ▼
 repository files · README/CLAUDE.md/AGENTS.md · .claude/settings*.json · .mcp.json
 .devharness/*.md · handoffs · commit messages · MCP responses · agent output
```

- The user and DevHarness's own code are trusted.
- The coding agent is **semi-trusted**: it is the official binary, but its
  behaviour is shaped by untrusted content, so it may be manipulated.
- Everything inside a repository, every handoff and every context file is
  **untrusted input**, including files DevHarness itself generated (they may
  have been edited since).

## Threat actors

1. **Malicious repository author**: plants instructions in docs, hooks in
   `.claude/settings.json`, MCP servers in `.mcp.json`, or symlinks.
2. **Prompt injector**: content reaching the agent through files, web pages,
   issues or MCP responses.
3. **Compromised or manipulated agent session**: reads files it should not,
   exfiltrates data, tampers with DevHarness state.
4. **Compromised dependency**: in DevHarness's npm tree or the agent's.
5. **Other local user**: on a shared machine.
6. **The user's own mistakes**: pasting secrets into context, deleting work.

Out of scope: an attacker with root, or arbitrary code execution as the same
user _outside_ DevHarness-managed processes (see residual risks), and the
security of Claude Code itself and Anthropic's services.

## Attack scenarios and mitigations

| #   | Scenario                                                                                         | Mitigations                                                                                                                                                                                                                            | Tested in                                                    |
| --- | ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| T1  | Agent is induced to read account credentials                                                     | Canaries beside the account profiles; marker sightings in the session transcript → event, **agent paused (SIGSTOP)**, decision required; trusted system text says not to touch account dirs; prompt tripwire flags `credential-access` | `sessions.test.ts` (pause on marker)                         |
| T2  | Repo hook in `.claude/settings.json` runs commands on session start                              | STRICT: untrusted settings excluded via `--setting-sources user` until the user reviews and trusts the exact content (hash-pinned; any change revokes trust)                                                                           | `cli.test.ts`, `sessions.test.ts`                            |
| T3  | Prompt injection in context/handoff ("ignore previous instructions…")                            | Content never in system prompt; referenced by path only; injection tripwire; STRICT requires typed confirmation; secrets/markers block priming                                                                                         | `injection.test.ts`, `handoffs-worktrees.test.ts`            |
| T4  | Hidden Unicode (bidi / zero-width / tag chars) in context                                        | Tripwire rule `hidden-unicode`; excerpts printed with visible escapes; repository scan for the DevHarness source itself                                                                                                                | `injection.test.ts`, `scripts/secret-scan.mjs`               |
| T5  | Secrets leak into handoffs, logs, DB, terminal                                                   | Redaction on every persisted string; deep redaction of audit data; auth status filtered to five safe fields; env values never stored; STRICT refuses secret-bearing handoffs/context                                                   | `redact.test.ts`, `storage.test.ts`, credential-hygiene test |
| T6  | Parent-shell `ANTHROPIC_API_KEY` silently overrides chosen account                               | Auth-override variables always removed; STRICT passes only an allowlist; config cannot pass secret-named vars in STRICT                                                                                                                | `env.test.ts`, `sessions.test.ts`                            |
| T7  | Path traversal / symlink escape via project or context paths                                     | Canonical paths, `safeJoin`, refusal of symlinked components, O_NOFOLLOW/O_EXCL atomic writes, dangerous project roots refused                                                                                                         | `filesystem.test.ts`, `cli.test.ts`                          |
| T8  | Command injection through names, branches, session ids                                           | Slug validation; `git check-ref-format`; `--` separators; UUID validation; spawn/execFile with argv arrays only; ESLint bans `exec`/`execSync`                                                                                         | `process.test.ts`, `ids-and-provider.test.ts`                |
| T9  | Malicious `.git/config` (fsmonitor, hooks, pager, external diff) executes on read-only git calls | Every git call forces `core.fsmonitor=false`, `core.hooksPath=/dev/null`, `core.pager=cat`, `diff.external=`; `--no-ext-diff --no-textconv`                                                                                            | code review (`worktrees/git.ts`)                             |
| T10 | Repo shadows `claude`/`git` via a relative `PATH` entry                                          | `findOnPath` ignores relative entries; executables must be absolute, regular, not world-writable, owned by user/root                                                                                                                   | `process.test.ts`                                            |
| T11 | Tampering with DevHarness config to weaken security                                              | Strict schema with literal floors (no auto-switch, audit/integrity always on, STRICT implies restricted env + canaries); HMAC'd integrity manifest; STRICT blocks sessions on mismatch                                                 | `config.test.ts`, `storage.test.ts`, `sessions.test.ts`      |
| T12 | Tampering with or deleting audit records                                                         | Hash chain in JSONL mirrored to SQLite; verification reports edits, deletions, injections; evidence never deleted                                                                                                                      | `storage.test.ts`                                            |
| T13 | Signalling the wrong process after PID reuse                                                     | PID + start-time token recorded and compared before any signal                                                                                                                                                                         | `process.test.ts`, `sessions.test.ts`                        |
| T14 | Orphaned agents                                                                                  | Supervisor forwards SIGTERM/SIGHUP, kills on exit, SIGKILL fallback; orphan state visible in `session list`                                                                                                                            | `sessions.test.ts`                                           |
| T15 | Database corruption                                                                              | `quick_check` on open; corrupt file preserved; newest healthy backup restored; event recorded                                                                                                                                          | `storage.test.ts`                                            |
| T16 | Accidental data loss                                                                             | Never deletes project dirs, account dirs, branches; worktree removal via `git worktree remove`, dirty requires `--force` + typed confirmation; context init never overwrites                                                           | `cli.test.ts`, `handoffs-worktrees.test.ts`                  |
| T17 | Running as root amplifies everything                                                             | Refuses to run as root                                                                                                                                                                                                                 | `exec.ts`                                                    |
| T18 | Other local users read DevHarness state                                                          | 0700 dirs / 0600 files, verified by `security status`                                                                                                                                                                                  | `filesystem.test.ts`, `security-cli.test.ts`                 |
| T19 | Policy-violating account rotation                                                                | No code path switches accounts; `auto_switch_on_usage_limit` and `selection_mode` are schema literals; usage limits are only reported                                                                                                  | `config.test.ts`, `sessions.test.ts`                         |

## Residual risks (stated honestly)

- **Same-user code execution defeats local controls.** Any process running as
  your user, including an agent's shell tool, can read the integrity key,
  rewrite the manifest, edit the database and audit log, or read account
  directories directly. DevHarness raises the cost and leaves evidence. It is
  not a sandbox. Use OS-level sandboxing or containers for untrusted code.
- **Canary detection is partial.** Marker sightings require the canary content
  to reach a transcript or file DevHarness scans. A tool that reads the file and
  sends it over the network without echoing it is not seen. Access-time
  signals depend on filesystem `atime` policy and are low-confidence. Backup or
  indexing tools may advance atime. DevHarness has no visibility into the
  network or other processes.
- **`fs.watch` is best-effort.** It may coalesce or miss events. The periodic
  sweep is the backstop (3-second granularity during sessions).
- **The pause is a SIGSTOP.** Work the agent already did before detection is
  not undone, and in-flight network requests may complete.
- **Prompt-injection detection is heuristic.** The real defence is structural
  separation and the agent's own safeguards; the tripwire only surfaces
  suspicious text to a human.
- **`--setting-sources user` scope.** It excludes project and local _settings_
  sources. Whether it also suppresses project `.mcp.json` servers depends on
  Claude Code (which separately asks before enabling project MCP servers).
  DevHarness still flags `.mcp.json` as untrusted until reviewed.
- **Git config hardening is not exhaustive.** Filter drivers configured in a
  repository's local `.git/config` could still run on `git status`. A cloned
  repository cannot set this; local write access can.
- **Native transcripts and keychain entries belong to Claude Code.** DevHarness
  does not encrypt or manage them.
- **The agent binary is trusted to be official.** DevHarness validates
  location, ownership and permissions, and records the version. It does not
  verify code signatures.
