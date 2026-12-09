# Security Policy

## Supported Versions

Enclave is under active hardening and maintenance. The `main` branch and latest tagged release are considered supported.

## Reporting a Vulnerability

Please report security issues privately by opening a GitHub Security Advisory draft in this repository.

Include:

- Enclave version / commit hash
- Host distro + kernel version
- Exact command sequence to reproduce
- Impact assessment (what can be read/written/executed)
- Any proof-of-concept code or logs

Do not open public issues for unpatched vulnerabilities.

## Response Process

1. Maintainer acknowledges the report.
2. Impact and exploitability are triaged.
3. A fix is developed and validated (`fmt`, `check`, `clippy`, `test`).
4. A coordinated disclosure and patch release is published.

## Security Scope

The control-plane and plugin threat model is in [docs/threat-model.md](docs/threat-model.md); workspace isolation, credential handling, and operational guidance are in [docs/security.md](docs/security.md); product constraints that affect deployment expectations are in [docs/limitations.md](docs/limitations.md).

Provider tokens are stored in the state directory under the rules in [docs/security.md](docs/security.md) (namespace-scoped, ownership/mode validated, never argv, never logged, scrubbed from captured exec output) and inherit the limitations listed there.

The current runtime hardening model includes user-namespace isolation, capability dropping, seccomp deny rules, read-only `/proc/sys` and `/sys` remounts, per-workspace network isolation, and optional AppArmor/SELinux integration hooks. Host policy definitions and setup-command trust remain operational concerns documented in [docs/security.md](docs/security.md).
