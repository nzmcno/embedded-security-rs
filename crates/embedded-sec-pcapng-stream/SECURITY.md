# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads, integer overflow in length or timestamp arithmetic), incorrect validation results, and information leakage through `Debug`/`Display` (packet data, option values, name-resolution addresses/names, Decryption Secrets Block contents must never be printed). This package is for authorized defensive analysis only; requests for offensive features (live interception, injection, decryption of captured traffic) are out of scope.

Never attach real captures to reports; build a minimal synthetic reproducer.
