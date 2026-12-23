# Security policy

This package (`embedded-sec-crl-inspect`) is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, a lookup that answers `NotListed` when a caveat applies, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
