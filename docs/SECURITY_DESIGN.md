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

| Control                                                                   | STANDARD                                            | STRICT (default)                                                 |
| ------------------------------------------------------------------------- | --------------------------------------------------- | ---------------------------------------------------------------- |
| Child environment                                                         | inherit, minus secret-named vars and auth overrides | allowlist only (+ `env_passthrough`, secret-named names refused) |
| Untrusted `.claude/settings*.json` / `.mcp.json`                          | warning                                             | excluded via `--setting-sources user` until `project trust`      |
| Integrity mismatch before a session                                       | warning                                             | session blocked                                                  |
| Open high/critical security event                                         | warning                                             | sessions for that project blocked until acknowledged             |
| Context with secrets or canary markers                                    | confirmation                                        | priming refused (`--no-context` still allowed)                   |
| Context/handoff with instruction-like content                             | confirmation (`--yes` accepted)                     | typed confirmation in an interactive terminal                    |
| Sensitive operations (trust, baseline, ack, account removal, mode change) | `--yes` accepted                                    | typed confirmation, interactive only                             |
| Live integrity alert during a session                                     | medium event                                        | high event, agent paused                                         |
| Canary detection                                                          | optional                                            | required                                                         |

Switching STRICT → STANDARD always requires a typed interactive confirmation.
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
- Auth-override variables (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
  `ANTHROPIC_BASE_URL`, `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CONFIG_DIR`,
  `CLAUDE_CODE_USE_*`, `DEVHARNESS_HOME`) are always stripped from the
  agent's environment so the chosen account is the account used.

## Process security

- `spawn`/`execFile` only, `shell: false`, argument arrays; ESLint forbids
  `exec`/`execSync`.
- Executables: absolute, canonical (realpath), regular file, executable, not
  world-writable, owned by the user or root. `PATH` lookup ignores relative
  entries. The validated realpath is what gets executed.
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
  running from an installed build, every `dist/*.js` file. It is authenticated
  with HMAC-SHA256 using `security/integrity.key` (32 random bytes, 0600) and
  compared in constant time.
- The manifest is rewritten only by DevHarness itself after its own config
  writes, or by `security baseline` after the user reviews the changes.
- `scripts/postbuild.mjs` writes a content-derived `buildId`. A new build id is
  reported as an application update, not as tampering. An edited file under an
  unchanged build id is reported as `modified`.
- Canary files are deliberately **not** in the manifest. Hashing them would
  update their access time and blind the access check. They have their own
  baselines.
- `PRAGMA quick_check` runs on every database open.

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
content lands in the agent transcript, DevHarness sees it, whichever tool was
used. Markers are masked as `[DEVHARNESS CANARY MARKER]` whenever DevHarness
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
3. incrementally scans the session's native transcript for markers (64-byte
   overlap so a marker split across reads is still found; a resumed session
   skips pre-existing content).

On a high/critical event the supervisor:

1. records the event (`security_events`) and an audit record;
2. attributes it to project, session and account;
3. sends **SIGSTOP** to the agent (status `paused`);
4. alerts on stderr with the event id and evidence path;
5. has preserved evidence in `security/evidence/<event-id>/`: copies of
   changed files, stat data, redacted transcript excerpts;
6. points to `security events show <id>` for an investigation summary and
   checklist;
7. waits for an explicit decision: `r`/`t` in the session's terminal, or
   `security events ack <id> --resume|--terminate` from another terminal. Only
   then does it send SIGCONT (+ SIGWINCH to redraw) or SIGTERM.

In STRICT mode the event stays a blocker for new sessions until acknowledged.

## Audit trail

- `logs/audit.jsonl`: one JSON record per line: `seq`, `ts`, `event`, `data`,
  `prev`, `hash = sha256([seq, ts, event, data, prev])`. Mirrored in
  `audit_events`.
- `security audit` verifies the chain (edits, deletions, insertions, seq gaps)
  and that the database head matches the file.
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
- Untrusted text printed to the terminal has ANSI/OSC escape sequences
  stripped and canary markers masked.

## Release hygiene

`scripts/secret-scan.mjs` (part of `npm run security:check` and CI) scans
tracked files for credential patterns, personal home paths, local state files
(databases, `.env`, audit logs, `.devharness/`) and hidden bidi/zero-width
characters. Test fixtures build fake secrets from fragments, so no
scanner-matching literal exists in the repository.
