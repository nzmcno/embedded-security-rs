# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package notes: deviations contain MAC/IP identifiers (personal data); redact before export. An adversary can exhaust the dedup table (counted in `MonitorStats::dedup_evictions`, causes duplicate reports) or the output buffer (counted in `Deviations::dropped`). Matching is exact; a spoofed identifier that equals an allowlisted one is not detected by this crate (combine with `embedded-sec-arp-observation`).
