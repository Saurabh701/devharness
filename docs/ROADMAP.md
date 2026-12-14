# Roadmap

DevHarness stays local-first, explicit and security-first. Items are ideas,
not promises; each must keep every constraint in the README's "What DevHarness
will never do" list.

## 0.2

- `devharness config` command for safe edits (claude executable path,
  `env_passthrough`) with validation and audit.
- `session attach`/`logs` style views using session summaries.
- Optional Linux `fanotify`-based canary access monitoring where the kernel
  and permissions allow it (opt-in, documented limits).
- Context templates per project type, and `context diff` against the last
  handoff.
- Shell completion scripts.
- Windows support investigation (process identity, permissions, signals).

## 0.3

- Second provider behind the `AgentProvider` interface, only where that agent
  documents per-profile configuration, session ids and resume.
- Signed handoffs (local key) to detect edits between creation and apply on
  another machine.
- Worktree `apply` workflow (diff review → main checkout), never auto-commit.

## Explicitly not planned

- Automatic account rotation, failover or usage-limit avoidance.
- Credential storage, copying, proxying or keychain manipulation.
- Telemetry, accounts or any hosted component.
- Model-generated memory that runs without the user asking.
