# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's
private vulnerability reporting ("Report a vulnerability" on the Security tab
of this repository). Include the version (`devharness --version`), your OS,
steps to reproduce, and what you expected.

You can expect an acknowledgement within 7 days. Fixes for confirmed issues are
released as soon as practical, and reporters are credited unless they prefer
otherwise.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Scope

In scope: anything that lets DevHarness expose, copy or misuse credentials;
bypass STRICT-mode controls; escape project/worktree boundaries; execute
commands from untrusted input; tamper with audit or integrity data without
detection; or leak secrets into DevHarness storage, logs or handoffs.

Out of scope: vulnerabilities in Claude Code itself or Anthropic services
(report those to Anthropic), and attacks that require root or arbitrary code
execution as the same OS user (documented residual risk, see
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)).

## Design documents

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/SECURITY_DESIGN.md](docs/SECURITY_DESIGN.md)
