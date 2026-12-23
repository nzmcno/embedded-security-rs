# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: robustness (panics, unbounded work), wrong outcomes (above all a definite outcome that something unresolved could change), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
