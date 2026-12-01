# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| latest `0.x` release (now 0.1.x) | yes: security fixes ship as a new patch or minor release |
| older `0.x` releases | no: upgrade to the latest |
| `main` | best effort |

While Kestrel is `0.x`, only the newest release gets security fixes. From
1.0, each minor release will be supported for at least 12 months; the exact
policy will be published with 1.0. Fixes are announced in the
[changelog](CHANGELOG.md) and as GitHub security advisories.

Release artifacts are signed: see
[verifying a download](docs/guide/security.md#verifying-a-download).

## Reporting a vulnerability

Please do **not** open a public issue. Use GitHub's private vulnerability
reporting ("Security" tab -> "Report a vulnerability") on this repository.
<!-- TODO: add a security contact email once one exists. -->

Include affected version/commit, a description, reproduction steps or a proof
of concept, and the impact you expect.

## Our process

- Acknowledgement within 5 working days.
- Initial assessment and severity rating within 10 working days.
- Fix and coordinated disclosure within 90 days at most; sooner for critical
  issues. Reporters are credited unless they prefer otherwise.
- Fixes ship with a regression test and a security advisory (GHSA/CVE as fit).

## Scope

The broker, CLI and libraries in this repository. Out of scope: vulnerabilities
in third-party dependencies that do not affect Kestrel (report upstream).
