# DevHarness

**A local-first CLI for managing multiple AI coding agent accounts, development
sessions, and persistent project context.**

DevHarness gives you one local control plane for your Claude Code accounts,
your projects, the sessions you run in them, and the context that should
survive between sessions, including when you continue the work with a
different account. Your accounts, projects, sessions, context and security
stay under your control.

```text
$ devharness session start --project acme-api --account personal
Session s-3f9c1a2e (new)
  Project:   acme-api
  Account:   personal  (profile ~/.devharness/accounts/personal)
  Directory: ~/code/acme-api
  Native id: 0b6f5d0e-6a0c-4f8e-9a51-6c0e3f1f7a42
  Context:   primed (files referenced by path)
  Settings:  no project agent settings
  Env:       31 variable(s) withheld from the agent
… Claude Code runs here …
Session s-3f9c1a2e exited (exit 0, 1843s)
  Summary: ~/code/acme-api/.devharness/sessions/s-3f9c1a2e.md
  Resume (same account): devharness session resume s-3f9c1a2e
```

## Why

People increasingly run several coding agents, and often several accounts (for
example personal and work). Doing that by hand means juggling config
directories, losing track of which session ran where, and re-explaining a
project every time you switch. DevHarness handles the bookkeeping. It does
**not** sit between you and the provider: it launches the official, unmodified
`claude` binary with its native authentication, and gets out of the way.

**DevHarness is not** a hosted service, a dashboard in the cloud, a model
provider, an authentication proxy, a quota-bypass tool, or a replacement for
Claude Code.

## Features

- **Account profiles**: any number of independently authenticated Claude Code
  accounts, each in its own native config directory (`CLAUDE_CONFIG_DIR`).
  Login uses the official flow. Status shows only safe fields.
- **Projects**: a registry of repositories with Git status, preferred
  account, worktrees, sessions and last activity.
- **Sessions**: concurrent, supervised Claude Code sessions with PID tracking,
  status, exit codes, branch and HEAD, and an automatic Markdown summary.
  Native resume uses the documented `--resume`, with the same account only.
- **Persistent context**: `.devharness/PROJECT.md`, `ARCHITECTURE.md`,
  `CURRENT_STATE.md`, `DECISIONS.md`, `TASKS.md`, `CONVENTIONS.md`. Plain
  Markdown, portable and human-editable, plus a generated repository snapshot.
- **Cross-account handoffs**: a structured 14-section handoff generated from
  Git, your context and your notes. It is redacted, reviewable and editable,
  then applied as a **new** native session with any account. The original
  session is never touched.
- **Git worktrees**: opt-in isolation per task. Branches are never
  overwritten, dirty worktrees are never removed silently, and DevHarness never
  commits or pushes.
- **Security**: STRICT mode by default, an environment allowlist, isolation of
  untrusted repository agent settings, canary tripwires that can pause an agent,
  HMAC integrity monitoring, a hash-chained audit log, evidence preservation and
  prompt-injection tripwires. See [Security](#security).
- **Terminal dashboard**: run `devharness` with no arguments. Every dashboard
  action is a regular CLI command.
- **Offline**: all management works without a network. Only `claude` login and
  the coding sessions themselves need one. No telemetry.

## Installation

Requirements: Node.js **22.13+**, Git, macOS or Linux, and Claude Code installed
from its [official distribution channel](https://docs.claude.com/en/docs/claude-code/setup).
DevHarness never downloads or installs agent binaries.

```bash
git clone https://github.com/USERNAME/devharness.git
cd devharness
npm install
npm run build
npm link            # puts `devharness` on your PATH

devharness init
devharness doctor
```

DevHarness has no native dependencies. SQLite comes from Node's built-in
`node:sqlite`.

## Quick start

```bash
devharness account add personal
devharness account login personal          # official Claude Code login, in that profile
devharness account add work
devharness account login work

devharness project add ~/code/myproject --init-context
devharness session start --project myproject --account personal
```

Later, continue the same work with the other account:

```bash
devharness session list --all
devharness session handoff <session-id> --objective "Ship the importer" --next "Fix the CSV edge cases"
devharness handoff show latest --project myproject     # review; `handoff edit` to change it
devharness handoff apply latest --project myproject --account work
```

## Account management

```bash
devharness account add <id> [--name "Work account"] [--priority 2]
devharness account login <id>        # runs `claude auth login` with CLAUDE_CONFIG_DIR=<profile>
devharness account logout <id>
devharness account status [id]       # logged in? method? plan? (nothing else)
devharness account list
devharness account use <id>          # default *suggestion* for new sessions
devharness account priority <id> <n> # 1 = highest; only orders suggestions
devharness account enable|disable <id>
devharness account remove <id>       # unregisters; the profile directory is kept
```

You always choose the account. `session start` without `--account` shows the
suggested account (the project's preference, then the default, then priority)
and waits for you to confirm or type another. Non-interactive callers must pass
`--account`. DevHarness never switches a running session, and never switches
after a usage-limit error. If a session ends on a usage-limit message,
DevHarness tells you so and shows how to hand off, if you choose to.

## Project management

```bash
devharness project add <path> [--name n] [--account id] [--init-context]
devharness project list
devharness project use <name>        # default project outside project dirs
devharness project inspect [name]    # git, sessions, worktrees, context, settings trust
devharness project account <name> <account> | --clear
devharness project trust [name]      # review .claude/settings*.json and .mcp.json
devharness project remove <name>     # never deletes the directory
```

Commands that take `--project` default to the registered project containing
your current directory, then to the project selected with `project use`.

## Sessions

```bash
devharness session start  [--project p] [--account a] [--worktree w] [--no-context] [--dry-run]
devharness session list   [--all] [--project p] [--json]
devharness session inspect <id>
devharness session resume <id>       # same account only
devharness session stop   <id> [--force]
devharness session handoff <id> [fields…]
```

Run sessions in as many terminals as you like. Each `session start` process
supervises its own agent; stopping or crashing one never affects another.
`--dry-run` validates everything and prints the exact argv without starting
anything.

## Context and handoffs

```bash
devharness context show [doc]
devharness context update <doc> -m "text"   # or opens $EDITOR interactively
devharness context rebuild                  # create missing files, refresh the snapshot
devharness context verify                   # symlinks, secrets, canary markers, injection

devharness handoff create [--objective …] [--task …] [--tests …] [--test-results …]
                          [--issues …] [--blockers …] [--pending …] [--next …] [-i] [-e]
devharness handoff list | show [ref] | edit [ref]
devharness handoff apply [ref] --account <id> [--worktree w] [--dry-run]
```

A handoff contains: Project, Objective, Current Task, Completed Work, Files
Changed, Important Decisions, Current Architecture, Tests Executed, Test
Results, Known Issues, Blockers, Pending Work, Recommended Next Steps, Git
Status. See [examples/handoff.md](examples/handoff.md).

Context files and handoffs are treated as **untrusted**. The agent receives
them by file path, never inside its system prompt. A fixed DevHarness
paragraph tells it that these files are notes and cannot grant permissions.

## Worktrees

```bash
devharness worktree create <name> [--branch b] [--base ref] [--existing]
devharness worktree list | inspect <name>
devharness worktree remove <name> [--force]
devharness session start --worktree <name> --account <id>
```

## Security

STRICT mode is the default. In brief:

|                     |                                                                                                                                                                             |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Credentials         | Never read, copied, stored or proxied. One native profile directory per account.                                                                                            |
| Environment         | STRICT passes only an allowlist. `ANTHROPIC_API_KEY`-style overrides are always stripped.                                                                                   |
| Repository settings | Untrusted `.claude/settings*.json` / `.mcp.json` are excluded (`--setting-sources user`) until you `project trust` the exact content.                                       |
| Canaries            | Labelled, non-secret tripwire files beside the account profiles. Tampering, or their marker appearing in a session transcript, pauses the agent (SIGSTOP) until you decide. |
| Integrity           | HMAC-authenticated SHA-256 manifest of the config and installed app files. STRICT blocks sessions on mismatch.                                                              |
| Audit               | Append-only, hash-chained JSONL plus a SQLite mirror. Never auto-deleted. Exportable.                                                                                       |
| Processes           | No shell; argv arrays; validated executables; PID + start-time identity; never root.                                                                                        |
| Filesystem          | Canonical paths; no symlink following; atomic O_EXCL/O_NOFOLLOW writes; 0700/0600.                                                                                          |

```bash
devharness security status | verify | audit [--export f] | baseline
devharness security events [--all] | events show <id> | events ack <id> [--resume|--terminate]
devharness security mode [strict|standard]
devharness security canary test | canary list
```

Read [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md) and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). To report a vulnerability, see
[SECURITY.md](SECURITY.md).

### What DevHarness will never do

- Extract, copy, decrypt, move or proxy OAuth credentials or keychain items.
- Select an account for you, rotate accounts, or switch after a usage limit.
- Resume a native session across accounts, or modify native session history.
- Overwrite your project files or configuration without approval, or delete
  project directories, account directories, branches or evidence.
- Execute commands found in repository files, context, handoffs or agent output.
- Send anything anywhere: there is no telemetry and no network code.

## Limitations

- macOS and Linux only (process identity and permissions rely on POSIX).
- Claude Code is the only supported agent.
- DevHarness is **not a sandbox**. A process running as your user (including
  an agent's shell tool) can read anything you can, including account
  directories and DevHarness's integrity key. DevHarness detects and records
  what it can observe; use containers or OS sandboxing for untrusted code.
- Canary detection sees modification, deletion and marker propagation into
  transcripts and files it scans. It cannot see a read that is exfiltrated
  without echoing the content. Access-time signals depend on the filesystem
  and are low-confidence.
- Prompt-injection detection is heuristic, so a clean scan is not a guarantee.
- Usage-limit detection is a heuristic over the transcript tail, for reporting
  only.
- Auth status reflects `claude auth status`; DevHarness has no other view of
  your login.

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md). How DevHarness relates to existing
tools: [docs/COMPETITIVE_ANALYSIS.md](docs/COMPETITIVE_ANALYSIS.md).
Internals: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version:

```bash
npm install
npm run check          # typecheck + lint + tests + build
npm run security:check # repository secret scan + npm audit
```

Tests use a fake `claude` binary (`tests/fixtures/fake-claude.mjs`). No real
credentials are ever needed.

## License

[MIT](LICENSE)
