# Competitive analysis

Research date: 2026-12-14. All repositories were inspected read-only through
the GitHub API (metadata, README, file tree, selected source files). No
third-party code was executed and **no code was copied into DevHarness**.

## The three referenced projects do not exist

The original brief pointed to `github.com/ccam/ccam`, `github.com/llmux/llmux`
and `github.com/cc-memory/cc-memory`. All three return **HTTP 404**, and
searches found no projects with those exact names. The analysis below covers
the closest real projects in each category.

## Projects reviewed

| Project                                                                                                             | Category                    | Language          | License                      | Stars*  | Last push* |
| ------------------------------------------------------------------------------------------------------------------- | --------------------------- | ----------------- | ---------------------------- | ------- | ---------- |
| [alansikora/llmux](https://github.com/alansikora/llmux)                                                             | workspace / account manager | Go                | MIT                          | 8       | 2026-05    |
| [2lab-ai/llmux](https://github.com/2lab-ai/llmux)                                                                   | multi-subscription proxy    | Rust              | MIT                          | 10      | 2026-12    |
| [realiti4/claude-swap](https://github.com/realiti4/claude-swap)                                                     | account switcher            | Python            | MIT                          | 5,360   | 2026-12    |
| [Dicklesworthstone/coding_agent_account_manager](https://github.com/Dicklesworthstone/coding_agent_account_manager) | account manager             | Go                | MIT with a rider (see below) | 219     | 2026-12    |
| [kbwo/ccmanager](https://github.com/kbwo/ccmanager)                                                                 | session manager             | TypeScript        | MIT                          | 1,287   | 2026-12    |
| [thedotmack/claude-mem](https://github.com/thedotmack/claude-mem)                                                   | memory system               | TypeScript        | Apache-2.0                   | 122,891 | 2026-12    |
| [coleam00/claude-memory-compiler](https://github.com/coleam00/claude-memory-compiler)                               | memory system               | Python            | **none**                     | 1,336   | 2026-04    |
| [haimbj1/mainstem](https://github.com/haimbj1/mainstem)                                                             | dashboard / handoff notes   | HTML/Python/shell | MIT                          | 1       | 2026-10    |

\* at the research date.

### Account managers

- **alansikora/llmux** isolates accounts with a **`CLAUDE_CONFIG_DIR` per
  profile**. A shell `claude()` wrapper resolves the profile by longest-prefix
  match on the current directory. It symlinks global skills/commands/agents
  into every profile and supports optional worktree sessions, with apply and
  unapply of diffs back to the main tree. It does no rate-limit rotation.
- **realiti4/claude-swap (`cswap`)**: the default mode **swaps the active
  credential in place** (macOS keychain item or `~/.claude/.credentials.json`)
  and keeps per-account backups. On Linux and Windows these backups are base64
  encoded, not encrypted. `cswap auto` **rotates accounts automatically** when
  usage crosses a threshold. A separate session mode uses `CLAUDE_CONFIG_DIR`
  per account and strips token environment variables.
- **coding_agent_account_manager (`caam`)**: the README describes a vault mode
  that copies auth files in and out, plus isolated and "shallow" profile modes
  using per-profile `HOME`/`CLAUDE_CONFIG_DIR`, and rate-limit failover in
  `caam run`. Its license is MIT plus a rider that grants **no rights to
  OpenAI, Anthropic, or anyone acting on their behalf**, and defines "use" to
  include analysing and indexing. DevHarness was built with AI assistance, so
  **only its README and LICENSE were read; its source was not examined, and
  nothing is derived from it.**
- **2lab-ai/llmux** is a local HTTP proxy that **holds subscription OAuth
  tokens** (plaintext in its config file) and routes requests across accounts
  with a scheduler. Its own README warns about vendor-policy risk.

### Session manager

- **kbwo/ccmanager**: an Ink/React TUI running each agent CLI in a
  pseudo-terminal. Session state (busy, waiting, idle) is inferred by matching
  each CLI's screen output with a debounce. It manages worktrees (create, merge,
  delete) and offers `.worktreeinclude`, multi-project mode, status hooks and
  devcontainer support. "Restore" relaunches the command, not the conversation.

### Memory systems

- **thedotmack/claude-mem**: Claude Code hooks stream tool activity to a local
  worker. A second "observer" model turns it into typed observations and
  session summaries stored in SQLite with full-text and embedding search, and
  injects an index at session start. It has `<private>` tags for exclusion.
  Anonymous telemetry is on by default, and an optional cloud sync is offered.
- **coleam00/claude-memory-compiler**: hooks pass transcripts to an Agent SDK
  step that writes daily logs and compiles concept articles; an index is
  injected at session start. **No license**, so all rights are reserved.
- **haimbj1/mainstem**: a local dashboard plus a long-lived tmux "master"
  session. A shell script rewrites a free-text handoff note on retirement or
  pre-compaction.

## Patterns adopted (independently implemented)

| Pattern                                                   | Seen in                                | DevHarness implementation                                                |
| --------------------------------------------------------- | -------------------------------------- | ------------------------------------------------------------------------ |
| One native config dir per account via `CLAUDE_CONFIG_DIR` | llmux (alansikora), cswap session mode | `accounts/<id>` + documented env var; no credential handling at all      |
| Strip token env vars before launching                     | cswap, caam (README)                   | `security/env.ts`: always strips auth overrides; STRICT allowlist        |
| Per-project account preference                            | llmux, cswap                           | `project add --account`, `project account`, shown as a _suggestion_ only |
| Ink TUI                                                   | ccmanager                              | `tui/`, presentation-only, every action is a CLI command                 |
| Worktree per task, outside the repo                       | ccmanager, llmux                       | `worktree create`, `~/.devharness/worktrees/<project>/<name>`            |
| Session summaries and a handoff note at session end       | claude-mem, mainstem                   | deterministic Markdown summaries and structured handoffs, no model calls |

## Deliberately not adopted

| Pattern                                                | Why not                                                                                                             |
| ------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| Swapping or copying credential files or keychain items | Violates "never extract, copy or move credentials"; base64 backups are not protection                               |
| Automatic rotation or failover on usage limits         | Bypasses subscription enforcement; DevHarness reports limits and leaves the decision to the user                    |
| Token-holding proxy                                    | Centralises credentials; ToS risk                                                                                   |
| AI-summarised memory, hook capture, embeddings         | Non-deterministic, adds model calls and a background worker; first release keeps context as human-editable Markdown |
| Telemetry or cloud sync                                | Local-first; no network code at all                                                                                 |
| Screen-scraping agent state                            | Fragile; DevHarness tracks process state and reads transcripts only for security markers and usage-limit reporting  |
| Copying native session data between profiles           | Would move auth-adjacent data across accounts; DevHarness hands off portable context instead                        |

## Gaps DevHarness fills

1. **Structured cross-account handoffs**: a fixed 14-section document generated
   from Git, context and user input; redacted, reviewed, editable, then applied
   as a _new_ native session with any account. Nothing reviewed offers this.
2. **Security monitoring**: canary tripwires with transcript marker detection,
   HMAC integrity manifest, hash-chained audit log, evidence preservation, and
   pausing the agent pending a human decision.
3. **STRICT mode**: environment allowlist, isolation of untrusted repository
   agent settings, typed confirmations, and blocking on open incidents.
4. **Explicit, auditable account choice**: every selection is recorded; no
   automatic paths exist in code or config.
5. **Session identity without guessing**: DevHarness assigns the native session
   UUID with the documented `--session-id`, so resume is exact and
   same-account only.

## Licensing constraints

- No code from any reviewed project is included. Similar ideas are
  implemented from scratch against Claude Code's documented interfaces.
- MIT projects (both llmux projects, cswap, ccmanager, mainstem) could be
  reused with attribution, but this was not needed.
- claude-mem (Apache-2.0) would require NOTICE retention and patent terms;
  some subdirectories carry other licenses. Not used.
- claude-memory-compiler has no license (all rights reserved). Not used.
- caam's rider excludes Anthropic-affiliated use. Not read beyond
  README/LICENSE and not used.

## Could not verify

Runtime behaviour of the reviewed tools was inferred from documentation and
partial source reading; none were run.
