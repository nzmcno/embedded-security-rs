# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package notes: findings contain MAC and IPv4 addresses (personal data); redact before export. Findings are indicators only; proxy ARP, VRRP/HSRP failover, DHCP reassignment and bridges cause benign ones. An adversary can churn the binding table (counted in `ArpStats::binding_evictions`) or the pending-request table (`pending_evictions`, may cause spurious `UnsolicitedReply`). This package never generates network traffic.
