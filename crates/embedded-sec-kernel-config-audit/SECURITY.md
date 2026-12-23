# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include the configuration of a real device in a report; its command line can contain passwords.

## Scope

Parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, information leakage. Any way to learn text from the file through the public API is a vulnerability. So is a weak setting among the listed options that gives no finding at all.

This package is for authorized defensive analysis of your own builds only. It runs and contacts nothing. Requests for offensive features are out of scope.
