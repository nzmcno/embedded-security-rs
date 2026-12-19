# Security policy

All code here is experimental, uncompiled and untested. Do not deploy it in production.

## Reporting a vulnerability

Use GitHub private vulnerability reporting on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not file public issues for undisclosed problems. Include the package name, commit SHA, input that triggers the issue (synthetic, please) and expected vs. actual behaviour.

## In scope

Panics, unbounded memory or CPU use, out-of-bounds reads, incorrect or missing findings, information leakage through `Debug`/`Display`/exports, license or provenance errors.

## Out of scope

Requests to add offensive capability (cracking, injection, deauthentication, exploitation, evasion, cloning). These are excluded by design; see `standards/security.md`.
