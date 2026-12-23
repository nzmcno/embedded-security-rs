# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include account files of a real system in a report; they contain password hashes.

## Not a password tool

- The package accepts no password, candidate or word list. It computes no hash and compares none.
- It exports no hash, salt or cost parameter. A password field is reduced while parsing to its scheme and state, and is then gone. No type, `Debug`, `Display` or finding shows it.
- It does not report that two accounts or two images share a hash, because that needs a comparison. This gap is deliberate.

## Scope

Parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, information leakage. Any way to learn text from the files, a salt or an exact cost, or to test a guess for a password, through the public API is a vulnerability.

This package is for authorized defensive analysis of your own images only. Requests for offensive features are out of scope.
