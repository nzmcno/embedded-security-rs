# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package notes: findings and summaries contain bridge and port MAC addresses; redact them before export. `Debug` leaves out
the MST configuration name. BPDUs are not authenticated: a sender can copy the identifier of a known bridge. This package
never generates network traffic.
