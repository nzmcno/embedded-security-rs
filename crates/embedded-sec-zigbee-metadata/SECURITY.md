# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports (extended addresses and extended PAN IDs are redacted in `Debug`). This package is for authorized defensive analysis only; it never decrypts, verifies MICs, handles keys or transmits. Requests for offensive features (key extraction, injection, replay, jamming) are out of scope.
