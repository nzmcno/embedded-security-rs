# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package notes: flow records contain IP addresses and ports, which can be personal data. Redact or pseudonymise before export. An adversary who can create many flows can push genuine flows out of a full table; this is visible through `OverflowBucket::evicted_flows` / `untracked_packets` and is not hidden.
