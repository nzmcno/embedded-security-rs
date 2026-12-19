# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package note: results are statistical estimates over supplied bytes, not cryptographic guarantees. Reports that an estimate is misleading for a documented use (e.g. classification thresholds) are welcome as normal issues.
