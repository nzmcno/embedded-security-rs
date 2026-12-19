# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports (DevAddr, DevEUI, JoinEUI and opaque payloads are redacted in `Debug`). This package is for authorized defensive analysis only; it never verifies MICs with keys, decrypts, handles keys or transmits. Requests for offensive features (key recovery, join or frame replay, spoofing) are out of scope.
