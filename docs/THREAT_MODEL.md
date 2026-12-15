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

| #   | Scenario                                                                                       | Mitigations                                                                                                                                                                                                                                                                                              | Tested in                                                    |
| --- | ---------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| T1  | Agent is induced to read account credentials                                                   | Canaries beside the account profiles; marker sightings in any of the session's transcripts → event, **agent and all its descendants paused**, re-stopped if continued behind your back, decision required; trusted system text says not to touch account dirs; prompt tripwire flags `credential-access` | `sessions.test.ts`, `review-regressions.test.ts`             |
| T2  | Repo hook in `.claude/settings.json` runs commands on session start                            | STRICT: untrusted settings excluded via `--setting-sources user` until the user reviews and trusts the exact content (hash-pinned; any change revokes trust)                                                                                                                                             | `cli.test.ts`, `sessions.test.ts`                            |
| T3  | Prompt injection in context/handoff ("ignore previous instructions…")                          | Content never in system prompt; referenced by path only; tripwire on normalised text (soft hyphens, zero-width, fullwidth folded) over every file in `.devharness/`; STRICT requires typed confirmation; secrets/markers block priming                                                                   | `injection.test.ts`, `review-medium.test.ts`                 |
| T4  | Hidden Unicode or terminal escapes in context, handoffs, settings or commit messages           | Tripwire rule `hidden-unicode`; every control/invisible character printed as a visible escape on review screens; handoffs quote embedded context so it cannot spoof sections; repository scan for the DevHarness source itself                                                                           | `review-medium.test.ts`, `scripts/secret-scan.mjs`           |
| T5  | Secrets leak into handoffs, logs, DB, terminal                                                 | Redaction on every persisted string; deep redaction of audit data; auth status filtered to five safe fields; env values never stored; STRICT refuses secret-bearing handoffs/context                                                                                                                     | `redact.test.ts`, `storage.test.ts`, credential-hygiene test |
| T6  | Parent-shell `ANTHROPIC_API_KEY` silently overrides chosen account                             | All `ANTHROPIC_*` and other auth overrides always removed; STRICT passes only an allowlist; config cannot pass secret-named vars in STRICT or code-loading vars in any mode                                                                                                                              | `env.test.ts`, `review-medium.test.ts`                       |
| T7  | Path traversal / symlink escape via project or context paths                                   | Canonical paths, `safeJoin`, refusal of symlinked components, O_NOFOLLOW/O_EXCL atomic writes, dangerous project roots refused                                                                                                                                                                           | `filesystem.test.ts`, `cli.test.ts`                          |
| T8  | Command injection through names, branches, session ids                                         | Slug validation; `git check-ref-format`; `--` separators; UUID validation; spawn/execFile with argv arrays only; ESLint bans `exec`/`execSync`                                                                                                                                                           | `process.test.ts`, `ids-and-provider.test.ts`                |
| T9  | Malicious `.git/config` runs programs during DevHarness git calls                              | Fixed overrides (fsmonitor, hooks, pager, external diff, signature verification, ssh/askpass); every program-valued key in repository-local config (filters, textconv, drivers) blanked with `-c key=` on every call                                                                                     | `review-regressions.test.ts`                                 |
| T10 | Repo shadows `claude`/`git`/`node` via a relative `PATH` entry                                 | `findOnPath` ignores relative entries; the agent's and helpers' `PATH` keep only absolute entries; `claude`, `git` and `$EDITOR` must be absolute, regular, not world-writable, owned by user/root                                                                                                       | `process.test.ts`, `review-medium.test.ts`                   |
| T11 | Tampering with DevHarness config or application files to weaken security                       | Strict schema floors; HMAC'd manifest covering config, `dist/` code and metadata, and the mode; config writes update only the config entry and refuse a hand-edited config; a changed config/baseline blocks sessions in any mode; `init` never recreates a missing baseline                             | `config.test.ts`, `review-regressions.test.ts`               |
| T12 | Tampering with or deleting audit records                                                       | Hash chain in JSONL; row-by-row comparison with the SQLite copy; keyed head checkpoint detects tail truncation; unknown fields rejected; evidence never deleted                                                                                                                                          | `storage.test.ts`, `review-medium.test.ts`                   |
| T13 | Signalling the wrong process after PID reuse                                                   | PID + start-time token recorded and compared before any signal                                                                                                                                                                                                                                           | `process.test.ts`, `sessions.test.ts`                        |
| T14 | Orphaned agents and descendants                                                                | Supervisor signals the whole agent process tree on stop, exit and terminate; SIGKILL fallback; orphan state visible in `session list`                                                                                                                                                                    | `sessions.test.ts`, `review-regressions.test.ts`             |
| T15 | Database corruption                                                                            | `quick_check` on open; recovery only on definite corruption (never on permission/lock errors); corrupt file preserved; newest healthy backup restored; audit records re-synced from the log; event recorded                                                                                              | `storage.test.ts`, `review-medium.test.ts`                   |
| T16 | Accidental data loss                                                                           | Never deletes project dirs, account dirs, branches; worktree removal via `git worktree remove`, dirty requires `--force` + typed confirmation; context init never overwrites                                                                                                                             | `cli.test.ts`, `handoffs-worktrees.test.ts`                  |
| T17 | Running as root amplifies everything                                                           | Refuses to run as root                                                                                                                                                                                                                                                                                   | `exec.ts`                                                    |
| T18 | Other local users read DevHarness state                                                        | 0700 dirs / 0600 files, verified by `security status`                                                                                                                                                                                                                                                    | `filesystem.test.ts`, `security-cli.test.ts`                 |
| T19 | Policy-violating account rotation                                                              | No code path switches accounts; `auto_switch_on_usage_limit` and `selection_mode` are schema literals; usage limits are only reported                                                                                                                                                                    | `config.test.ts`, `sessions.test.ts`                         |
| T20 | An agent runs `devharness` to approve its own sensitive operation (ack, trust, baseline, mode) | Refused when the session marker is set or a live agent is in the process ancestry; in STRICT a paused session resumes only by typing `resume` at its own terminal                                                                                                                                        | `review-regressions.test.ts`                                 |
| T21 | Repository plants lock files (FIFO, symlink, fake owner) to hang DevHarness                    | Locks live in `~/.devharness/locks/`; owner = PID + start time; non-blocking, no-follow reads; stale locks renamed aside                                                                                                                                                                                 | `review-medium.test.ts`                                      |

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
- **The pause is a SIGSTOP of the agent's process tree.** Work done before
  detection is not undone, and in-flight network requests may complete. A
  process that left the tree beforehand (e.g. daemonised) is not paused, and a
  same-user process can still send SIGCONT; DevHarness re-stops the tree and
  records a critical event, but cannot prevent it.
- **The self-approval guard is a tripwire.** Same-user code can remove
  `DEVHARNESS_SESSION_ID`, detach from the agent's process tree, and drive a
  pseudo-terminal to type confirmations. Typed confirmation proves interaction
  with a terminal, not that a human is present.
- **Upgrades need a baseline.** The build id is not secret, so it cannot tell
  an upgrade from tampering. In STRICT, sessions are blocked after any change
  to the installed files until you run `security baseline`.
- **Prompt-injection detection is heuristic.** The real defence is structural
  separation and the agent's own safeguards; the tripwire only surfaces
  suspicious text to a human.
- **`--setting-sources user` scope.** It excludes project and local _settings_
  sources. Whether it also suppresses project `.mcp.json` servers depends on
  Claude Code (which separately asks before enabling project MCP servers).
  DevHarness still flags `.mcp.json` as untrusted until reviewed.
- **Git hardening covers known program-valued keys.** Keys are neutralised by
  pattern; a future git feature that runs a program from a new config key
  would not be covered until added. Program keys in your own global or system
  config are trusted. Neutralising repository filters means `worktree create`
  checks out raw (unfiltered) content for repositories that configure filters
  locally, e.g. local Git LFS installs.
- **Canary markers must appear verbatim.** Content that is encoded (base64,
  hex) or transformed before it reaches a transcript is not recognised.
- **Checks at a moment in time.** A handoff is re-verified against what you
  reviewed immediately before launch; the agent reads it afterwards, so a
  change made after launch is not detected. Repository settings trust is
  checked at launch. Changes to an account's program-running settings
  (`hooks`, `statusLine`, `apiKeyHelper`, `env`, …) are detected when the
  session ends, not while it runs.
- **Process identity on macOS has 1-second resolution.** The start-time token
  comes from `ps -o lstart`; a PID reused within the same second as the
  original start would be accepted. Linux uses clock ticks since boot.
- **Native transcripts and keychain entries belong to Claude Code.** DevHarness
  does not encrypt or manage them.
- **The agent binary is trusted to be official.** DevHarness validates
  location, ownership and permissions, and records the version. It does not
  verify code signatures.
