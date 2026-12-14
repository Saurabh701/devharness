# Contributing to DevHarness

Thanks for helping. DevHarness is a security-sensitive tool that runs next to
people's credentials, so the bar for changes is: small, tested, explicit.

## Setup

```bash
git clone https://github.com/USERNAME/devharness.git
cd devharness
npm install
npm run check            # typecheck, lint, tests, build
npm run security:check   # secret scan + npm audit
```

Use a throwaway data directory while developing:

```bash
export DEVHARNESS_HOME=$(mktemp -d)
node dist/index.js init
```

## Ground rules

1. **Never handle credentials.** No reading, copying or proxying anything in
   account profile directories or the keychain. Use only documented provider
   interfaces.
2. **No automatic account selection or switching**, in code or config.
3. **No shell.** Use `spawnChild`/`runCapture` (`src/process/exec.ts`) with
   argument arrays. ESLint rejects `exec`/`execSync`.
4. **All filesystem writes** go through `src/security/fs-safe.ts`.
5. **All SQL** uses prepared statements with bound parameters. Schema changes
   are new migrations, never edits to released ones.
6. **Untrusted input stays data.** Never put repository, context or handoff
   content into a system prompt or a command line, and never execute it.
7. **Audit what changes state**, and never log secret values.
8. **No fake functionality.** If something cannot be done through a supported
   interface, leave it out and document the limitation.
9. **Security changes need tests**, including the failure case.

## Code layout

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Services never print; CLI
commands never contain business rules; the TUI only renders snapshots and
emits CLI argv.

## Tests

- `tests/unit`: pure modules (redaction, env, config, injection, provider, TUI).
- `tests/security`: filesystem, process, storage attack cases.
- `tests/integration`: full CLI flows against a temporary home and the fake
  `claude` in `tests/fixtures/fake-claude.mjs`. Its behaviour is controlled by
  `fake-behavior.json` in the account profile (see `setBehavior` in
  `tests/helpers.ts`).

Fake secrets in tests must be built from string fragments so that the
repository itself never contains scanner-matching literals.

## Commits and pull requests

- Keep PRs focused; describe the user-visible change and the security impact.
- Update `CHANGELOG.md` and docs when behaviour changes.
- CI must be green: typecheck, lint, format, tests, build, secret scan, audit.
