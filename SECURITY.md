# Security Policy

## Supported versions

Kestrel is pre-release. Only the latest commit on `main` is supported until v1.0.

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
