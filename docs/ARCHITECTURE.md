# Architecture

DevHarness is a single-user, local CLI. It has no server, no daemon and no
network code of its own. Everything it manages lives in `~/.devharness/`
(or `$DEVHARNESS_HOME`) and in each project's `.devharness/` directory.

## Module map

```text
src/
├── index.ts            entry point: root check, dashboard (TTY, no args) or CLI
├── app.ts              composition root: paths, config, db, audit, events, canaries, provider
├── cli/                Commander command tree; presentation and confirmations only
│   ├── program.ts      builds a fresh command tree (used by the CLI and the TUI)
│   ├── io.ts           IO abstraction, confirmations, untrusted-output sanitising
│   ├── shared.ts       action wrapper (errors → exit codes), account chooser, $EDITOR
│   └── commands/       system, account, project, session, context, handoff, worktree, security
├── tui/                Ink dashboard: renders a snapshot, returns an action
├── config/             paths, Zod schema (security floors as literals), YAML load/save
├── database/           node:sqlite loader, migrations, integrity check, backup, recovery
├── accounts/           account profiles (CLAUDE_CONFIG_DIR per account)
├── projects/           project registry, path validation, agent-settings trust
├── context/            .devharness/*.md templates, append, rebuild, verify
├── handoffs/           deterministic handoff rendering, review, application records
├── worktrees/          hardened Git wrapper, worktree lifecycle
├── sessions/           planning (pure), records, reconciliation, stop; supervisor
├── process/            executable validation, spawn/execFile wrappers, PID identity
├── providers/          AgentProvider interface + Claude Code implementation
├── security/           fs-safe, redaction, env allowlist, audit chain, integrity,
│                       canaries, events, live monitor, injection tripwire
└── util/               errors/exit codes, ids
```

### Boundaries

| Layer                                                                             | May depend on                                      | Must not                                    |
| --------------------------------------------------------------------------------- | -------------------------------------------------- | ------------------------------------------- |
| `tui/`                                                                            | `tui/data.ts` snapshot, emits CLI argv             | call services or write state                |
| `cli/`                                                                            | services, `io`                                     | contain business rules beyond confirmations |
| services (`accounts`, `projects`, `context`, `handoffs`, `worktrees`, `sessions`) | `security/`, `process/`, `database/`, `providers/` | print to the terminal                       |
| `security/`, `process/`, `database/`                                              | `util/`                                            | know about the CLI                          |
| `providers/`                                                                      | `process/`                                         | know about DevHarness storage               |

`App` (in `app.ts`) is passed to every service by constructor. There is no DI
container; tests construct `App` with a temporary home, a scripted IO and a
fake `claude` on `PATH`.

## Storage

```text
~/.devharness/                      (0700)
├── config.yaml                     (0600) validated on every load; integrity-protected
├── accounts/<id>/                  (0700) native Claude Code config dir = CLAUDE_CONFIG_DIR
├── accounts/.devharness-canary/    canary next to the account profiles
├── worktrees/<project>/<name>/     git worktrees (outside the repository)
├── data/devharness.db              (0600) SQLite metadata
├── data/backups/*.db               VACUUM INTO backups (rotated)
├── logs/audit.jsonl                (0600) hash-chained audit trail
└── security/
    ├── integrity.key               (0600) HMAC key for the manifest
    ├── integrity.json              integrity manifest (HMAC-authenticated)
    ├── canaries/store/             canary
    └── evidence/<event-id>/        preserved incident evidence (never deleted)

<project>/.devharness/
├── PROJECT.md ARCHITECTURE.md CURRENT_STATE.md DECISIONS.md TASKS.md CONVENTIONS.md
├── sessions/<session-id>.md        session summaries written by the supervisor
└── handoffs/<stamp>-<id>.md        handoffs (0600)
```

SQLite tables: `account_activity`, `projects`, `worktrees`, `sessions`,
`handoffs`, `handoff_applications`, `context_files`, `audit_events`,
`security_events`, `canaries`, `meta`, `schema_migrations`. No column holds a
credential, token, environment value or file content. Migrations are
forward-only (`src/database/migrations.ts`).

The account registry (id, name, priority, enabled) lives in `config.yaml`, as
in the documented example. Activity timestamps live in SQLite.

### Why `node:sqlite`

Node's built-in SQLite driver means zero native dependencies: no compiler
toolchain at install time and a smaller supply chain. Node 22/24 still label it
experimental; DevHarness suppresses exactly that one warning
(`src/database/sqlite.ts`). Minimum Node: 22.16 (`DatabaseSync.isTransaction`).

## Session lifecycle

```text
session start ──► SessionService.plan()        pure validation, no side effects
                    • account enabled? profile dir exists? claude found + validated?
                    • cwd = project or registered worktree (canonical, must be inside)
                    • integrity check, canary check, open blocking events  (STRICT: block)
                    • untrusted .claude/settings*.json / .mcp.json   (STRICT: --setting-sources user)
                    • context verification (STRICT: secrets/markers block priming)
                    • env allowlist, argv array, native session UUID
              ──► CLI shows the plan, applies STRICT confirmations
              ──► Supervisor.run(plan)
                    • INSERT session (status starting, supervisor pid + start token)
                    • spawn claude (stdio inherit, no shell, argv array)
                    • record child pid + start token, status running
                    • SessionMonitor: fs.watch + 3 s sweep (canaries, integrity, transcript markers)
                    • alert ≥ high → SIGSTOP agent, status paused, wait for explicit decision
                    • SIGTERM/SIGHUP → forward to agent, SIGKILL after 5 s; SIGINT ignored (tty delivers it)
                    • exit → final sweep, record exit code/signal, usage-limit heuristic,
                      session summary in .devharness/sessions/, audit
```

Each session has its own supervisor process (the `devharness session start`
process in that terminal). Sessions share nothing at runtime except the SQLite
file, so one session ending or crashing never affects another.

`session list` reconciles records with reality: a session is `lost` only when
both its supervisor and its agent are gone, comparing PIDs **and** their
recorded start times so a reused PID is never mistaken for a live session.

### Native resume vs. handoff

- `session resume <id>` uses Claude Code's documented `--resume <uuid>` with
  the **same** `CLAUDE_CONFIG_DIR`. DevHarness assigned that UUID at start with
  `--session-id`, so it never guesses session ids. A different account is refused.
- `handoff apply --account <other>` starts a **new** native session with a
  first message that points at the handoff file by path. The original session
  and its transcript are never touched.

### What the agent is told

Two separate channels, never mixed:

1. **Trusted:** a fixed, DevHarness-authored paragraph via
   `--append-system-prompt` (`TRUSTED_SYSTEM_APPEND`), stating that
   `.devharness/` content is untrusted project data.
2. **Untrusted:** the first user message references context and handoff files
   **by path**; no file content is placed on the command line or in the system
   prompt. When the session runs in a worktree, the main checkout's
   `.devharness/` is granted with `--add-dir`.

## Provider abstraction

`AgentProvider` (`src/providers/types.ts`) captures what orchestration needs:
locate/version, per-profile environment, login/logout argv, safe auth status,
session argv, transcript lookup, repository settings files and a usage-limit
heuristic. Only Claude Code is implemented; no other agent is advertised.

## TUI

`devharness` with no arguments in an interactive terminal opens the Ink
dashboard. It renders a read-only snapshot (`tui/data.ts`), waits for one
keypress action and returns CLI argv; `tui/run.tsx` runs that argv through a
freshly built command tree, then re-renders. Every dashboard action is
therefore exactly a CLI command, printed before it runs.

## Exit codes

| Code | Meaning                                                    |
| ---- | ---------------------------------------------------------- |
| 0    | success                                                    |
| 1    | error / check failed                                       |
| 2    | usage or validation error                                  |
| 3    | not found                                                  |
| 4    | blocked by security policy                                 |
| 5    | conflict (already exists, active sessions, dirty worktree) |
| 6    | missing dependency (claude, git)                           |
| 7    | cancelled by the user                                      |
