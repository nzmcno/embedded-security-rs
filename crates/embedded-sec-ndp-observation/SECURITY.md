# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package notes: findings contain IPv6 and MAC addresses (personal data); redact before export. DNSSL names and captive-portal URIs are never printed by `Debug`, but `DomainName::wire`, `DomainName::write_dotted` and `CaptivePortal::uri` expose them on request. Findings are indicators only: router failover, renumbering, privacy addresses, proxies and address reuse cause benign ones. An adversary on the link can churn the bounded tables (evictions are counted in `NdpStats`), spoof allowlisted router addresses when no MAC is configured or observable, wait out TTLs, craft fingerprint collisions for DNSSL / captive-portal change detection, and hide ND messages behind extension headers or fragments unless the caller walks headers and reports `fragmented`. This package never generates network traffic.
