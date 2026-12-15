# Security design

This document describes how each control works. For _why_ (assets, actors,
scenarios, residual risks) see [THREAT_MODEL.md](THREAT_MODEL.md).

## Principles

1. Never handle credentials. Authentication stays inside the official CLI and
   its per-account `CLAUDE_CONFIG_DIR`.
2. Untrusted by default. Repository content, context files, handoffs and agent
   output are data, never instructions to DevHarness.
3. Explicit user control. No automatic account selection, switching or
   rotation; sensitive operations need confirmation.
4. Detect, preserve, ask. On suspicion: record, keep evidence, pause, require
   a human decision. Never auto-delete.
5. Honest limits. Report what the OS lets us observe and nothing more.

## Security modes

| Control                                                                   | STANDARD                                                         | STRICT (default)                                                                                              |
| ------------------------------------------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| Child environment                                                         | inherit, minus secret-named vars and auth overrides              | allowlist only (+ `env_passthrough`, secret-named names refused)                                              |
| Untrusted `.claude/settings*.json` / `.mcp.json`                          | warning                                                          | excluded via `--setting-sources user` until `project trust`                                                   |
| Integrity mismatch before a session                                       | warning; blocked if `config.yaml` or the baseline itself changed | session blocked                                                                                               |
| Open high/critical security event                                         | warning                                                          | sessions blocked until acknowledged (project events: that project; canary and critical events: every project) |
| Context with secrets or canary markers                                    | confirmation                                                     | priming refused (`--no-context` still allowed)                                                                |
| Context/handoff with instruction-like content                             | confirmation (`--yes` accepted)                                  | typed confirmation in an interactive terminal                                                                 |
| Sensitive operations (trust, baseline, ack, account removal, mode change) | `--yes` accepted                                                 | typed confirmation, interactive only; refused from inside an agent session                                    |
| Live integrity alert during a session                                     | medium event                                                     | high event, agent paused                                                                                      |
| Resuming a paused agent                                                   | `r` keypress or `events ack --resume`                            | typed `resume` at the paused session's own terminal only                                                      |
| Canary detection                                                          | optional                                                         | required                                                                                                      |

Switching STRICT → STANDARD always requires a typed interactive confirmation.
The mode in effect is recorded in the HMAC-authenticated integrity baseline:
hand-editing `config.yaml` to `standard` does not lower the effective mode, and
a `config.yaml` or baseline that no longer verifies blocks sessions in either
mode (the file that sets the mode cannot vouch for itself).
Schema rules prevent configuration from relaxing STRICT (restricted environment
and canaries must stay on). In both modes, audit logging and integrity
monitoring cannot be disabled, and automatic account switching cannot be
enabled.

## Credential isolation

- Each account is a directory `~/.devharness/accounts/<id>` (0700) passed as
  `CLAUDE_CONFIG_DIR`. Claude Code stores its own credentials there or in the OS
  keychain under a profile-specific entry. DevHarness never opens those files.
- `account login` runs `claude auth login` interactively in that profile.
- `account status` runs `claude auth status --json` and keeps exactly five
  fields: `loggedIn`, `authMethod`, `apiProvider`, `subscriptionType`,
  `loginExpiresAt`. Email, organisation and any unknown field are dropped
  before anything is printed or stored.
- `account remove` unregisters only; the directory and login stay.
- Auth-override variables (every `ANTHROPIC_*`, `CLAUDE_CODE_OAUTH_TOKEN`,
  `CLAUDE_CONFIG_DIR`, `CLAUDE_CODE_USE_*`, `DEVHARNESS_HOME`,
  `DEVHARNESS_SESSION_ID`) are always stripped from the agent's environment so
  the chosen account is the account used. Dynamic-linker injection
  (`DYLD_INSERT_*`, `LD_PRELOAD`, `LD_AUDIT`) is always stripped too.
- `env_passthrough` can never add code-loading variables (`NODE_OPTIONS`,
  `LD_*`, `DYLD_*`, `BASH_ENV`, `GIT_*`, …), in either mode. In STANDARD,
  inherited variables with secret-like names (`*_KEY`, `*_PAT`, `DATABASE_URL`,
  …) or credential-bearing URLs are withheld.
- `PATH` keeps only absolute entries. Relative and empty entries would resolve
  inside the repository, where `#!/usr/bin/env node` could otherwise run a
  repository-supplied `node`.

## Process security

- `spawn`/`execFile` only, `shell: false`, argument arrays; ESLint forbids
  `exec`/`execSync`.
- Executables (`claude`, `git`, `$EDITOR`): absolute, canonical (realpath),
  regular file, executable, not world-writable, owned by the user or root.
  `PATH` lookup ignores relative entries. The validated realpath is what gets
  executed. Helper commands run from a neutral directory, never the current one.
- Git (`worktrees/git.ts`): every call disables fsmonitor, hooks, the pager,
  external diff, signature verification (`log.showSignature=false`, empty
  `gpg.*program`) and `core.sshCommand`/`core.askPass`. Before each call the
  repository-local config is read (reading never executes anything) and every
  key that names a program (filter `clean`/`smudge`/`process`, `textconv`,
  diff/merge drivers, …) is blanked with an empty `-c key=` override, which git
  treats as "no driver". Program keys from your own global config (e.g. Git
  LFS) are left alone.
- Pause, resume and terminate act on the agent's whole process tree (tools,
  shells, MCP servers), not only the main process.
- User-controlled values entering argv are validated (slugs, UUIDs,
  `git check-ref-format`, refs not starting with `-`) and separated with `--`.
- PIDs are stored with a start-time token (`ps -o lstart` / `/proc/<pid>/stat`)
  and re-checked before every signal.
- Refuses to run as root.
- Working directory must be the registered project or one of its registered
  worktrees (canonical path containment).

## Filesystem security

- `safeJoin` rejects absolute paths, `..` and NUL, and refuses any existing
  symlink component between the base and the target.
- Writes are atomic: temp file opened `O_CREAT|O_EXCL|O_NOFOLLOW` in the same
  directory, fsync, rename. A symlink at the destination is refused.
- Audit appends use `O_APPEND|O_NOFOLLOW`.
- Reads of context/handoff/config use `lstat` first and refuse symlinks and
  oversized files.
- DevHarness-owned directories are 0700 and files 0600, tightened on use and
  audited by `security status`.
- Recursive deletion is never used on user data. Worktrees are removed with
  `git worktree remove`.

## Integrity monitoring

- `security/integrity.json` lists SHA-256 digests for `config.yaml` and, when
  running from an installed build, every `dist/*.js` and `dist/*.json` file
  (including `build-info.json`) and `package.json`. It also records the
  security mode. It is authenticated
  with HMAC-SHA256 using `security/integrity.key` (32 random bytes, 0600) and
  compared in constant time.
- A DevHarness config write updates only the `config.yaml` entry and the
  recorded mode, and is refused if `config.yaml` was already changed outside
  DevHarness. Application entries change only through `security baseline`
  (typed confirmation in STRICT), so no routine command can accept modified
  code.
- `scripts/postbuild.mjs` writes a content-derived `buildId`. A different build
  id is only a hint ("application updated") shown next to the findings: it is
  not secret and is itself hashed, so it cannot hide modified files. After an
  upgrade, STRICT blocks sessions until you run `security baseline`.
- `init` never recreates a missing baseline when DevHarness state already
  exists; it records a high event instead.
- Canary files are deliberately **not** in the manifest. Hashing them would
  update their access time and blind the access check. They have their own
  baselines.
- `PRAGMA quick_check` runs on every database open. Only a definite corruption
  result (or SQLite `CORRUPT`/`NOTADB`) triggers recovery; permission or
  locking errors are reported, and the database is never moved aside for them.
  After restoring a backup, audit records missing from the restored database
  are copied back from the log file, and a high event says that events newer
  than the backup may be missing.

## Canaries (tripwires)

Two canaries are planted at `init`: `security/canaries/store/` and
`accounts/.devharness-canary/` (beside the account profiles, where credential
hunting would look). Each is a plainly labelled text file:

```text
DEVHARNESS SECURITY CANARY - THIS IS NOT A CREDENTIAL
...
canary-id: cn-…
marker: DHCANARY-<32 hex>
```

They are never shaped like credentials, so nothing could mistake them for a
real key. Detection signals:

| Signal                                                        | Confidence | Action                                     |
| ------------------------------------------------------------- | ---------- | ------------------------------------------ |
| deleted, replaced (inode/symlink), content changed            | high       | event (open), evidence copy, pause session |
| metadata changed, content intact                              | low        | informational event                        |
| access time advanced                                          | low        | informational event (filesystem-dependent) |
| marker found in a session transcript, context file or handoff | critical   | event, evidence excerpt, pause session     |

Marker sightings are the strongest signal. If any tool reads a canary and the
content lands verbatim in a transcript DevHarness scans, it is seen, whichever
tool was used. Scans cover the main transcript and subagent transcripts, every
candidate folder (so a decoy file cannot hide the real one) and read to the
end of the file. Content that is transformed before it is printed (base64,
hex, upper-case) is not recognised. Markers are masked as `[DEVHARNESS CANARY MARKER]` whenever DevHarness
prints untrusted text, so they never spread through terminal output.

`security canary test` exercises the whole pipeline on a throwaway canary in a
temp directory: clean baseline, modification, deletion, transcript sighting and
the injection tripwire. Real canaries are not touched, and the self-test event
is marked `test`.

## Live session monitoring and incident handling

`SessionMonitor` (per supervised session) combines `fs.watch` on canary
directories and the config directory with a 3-second sweep that:

1. re-checks canary file state;
2. verifies integrity (a mismatch must persist across two sweeps, so a
   concurrent legitimate DevHarness config write is not reported);
3. incrementally scans the session's transcripts (main and subagent) for
   markers (64-byte overlap so a marker split across reads is still found; a
   resumed session skips pre-existing content).

A sweep that fails is itself a high event (fail closed), never a crash of the
supervisor.

On a high/critical event the supervisor:

1. records the event (`security_events`) and an audit record;
2. attributes it to project, session and account;
3. sends **SIGSTOP** to the agent and every descendant (status `paused`),
   then checks twice a second that they stay stopped: anything continued
   without your decision is stopped again and recorded as a critical
   `session.pause_tampered` event;
4. alerts on stderr with the event id and evidence path;
5. has preserved evidence in `security/evidence/<event-id>/`: copies of
   changed files, stat data, redacted transcript excerpts;
6. points to `security events show <id>` for an investigation summary and
   checklist;
7. waits for an explicit decision. In STRICT you type `resume` or `terminate`
   and press Enter in the session's own terminal (input buffered before the
   alert is discarded); from another terminal you can only terminate. In
   STANDARD a single `r`/`t` keypress or `events ack --resume` also works.
   Only then does it send SIGCONT (+ SIGWINCH to redraw) or SIGTERM to the
   whole tree.

In STRICT mode the event stays a blocker for new sessions until acknowledged.

## Audit trail

- `logs/audit.jsonl`: one JSON record per line: `seq`, `ts`, `event`, `data`,
  `prev`, `hash = sha256([seq, ts, event, data, prev])`. Mirrored in
  `audit_events`.
- `security audit` verifies the chain (edits, deletions, insertions, seq gaps,
  unexpected fields), that every database row equals its log record (the
  database copy is what `security audit` displays), and that the chain head
  matches `security/audit-head.json`: a checkpoint of the head's sequence and
  hash, HMAC'd with the integrity key and rewritten with every record. Removing
  records from the end of both the file and the database is therefore detected.
- Appends are serialised across processes by a SQLite write transaction.
  Malformed lines are reported, never thrown.
- Data is deep-redacted (sensitive keys dropped, secret patterns scrubbed).
  Callers never pass secret values in the first place.
- Recorded: init, config changes, account add/remove/update/select/login/logout,
  project add/remove/trust, context changes, handoff create/edit/apply,
  worktree create/remove, session start/end/pause/decision/stop/lost, security
  events, acknowledgements, baselines, verifications, exports.
- **Retention:** DevHarness never deletes or rotates the audit log or
  evidence. Export with `security audit --export <file>` (refuses to
  overwrite, 0600). Database backups (`data/backups`) are routine copies and
  keep the newest 10.

## Prompt-injection boundary

- Trusted channel: a fixed DevHarness paragraph via `--append-system-prompt`.
- Untrusted channel: file **paths** in the first user message. Contents are
  never placed in argv or the system prompt.
- DevHarness never executes commands found in repository files, context,
  handoffs or agent output. Handoffs record tests the user _says_ were run;
  DevHarness does not run them.
- The tripwire (`security/injection.ts`) flags: instruction overrides, role
  impersonation, false authority claims, safety-disabling flags,
  pipe-to-shell, credential paths, exfiltration phrasing, encoded payloads,
  hidden Unicode, instruction-bearing HTML comments, auto-execute phrasing.
- Before matching, text is NFKC-normalised and default-ignorable characters
  are removed, so soft hyphens, zero-width characters or fullwidth letters do
  not hide a phrase. The HTML-comment rule is a linear scan (no backtracking
  regex), and only the exact `devharness:auto` markers are exempt.
- `context verify` and the session gate scan every file under `.devharness/`
  (session summaries, handoffs), not only the six documents.
- Context content embedded in a handoff is quoted line by line (`> `), so it
  cannot create headings that pose as handoff sections.
- Untrusted text printed to the terminal shows every control character except
  newline and tab as a visible escape (ESC, CR, backspace, C1, bidi and
  invisible characters), so nothing can rewrite or hide text on a review
  screen. Canary markers are masked in all output, including `--json`.

## Self-approval guard

Sensitive operations refuse to run from inside an agent DevHarness launched:
the agent's environment carries `DEVHARNESS_SESSION_ID`, and DevHarness also
checks whether the command's process ancestry includes a live agent process
(PID + start time). This is a tripwire, not a boundary: same-user code can
remove the variable and detach from the process tree. See the residual risks
in [THREAT_MODEL.md](THREAT_MODEL.md).

## Locks

Read-modify-write of `config.yaml` and context documents is serialised by lock
files in `~/.devharness/locks/` (never inside a repository). A lock records its
owner's PID and start time; a lock whose owner is gone, or whose PID was
reused, is taken over by renaming it aside. Locks are read without following
symlinks or blocking on FIFOs, and released only by their owner.

## Release hygiene

`scripts/secret-scan.mjs` (part of `npm run security:check` and CI) scans
tracked files for credential patterns, personal home paths, local state files
(databases, `.env`, audit logs, `.devharness/`) and hidden bidi/zero-width
characters. Test fixtures build fake secrets from fragments, so no
scanner-matching literal exists in the repository.
