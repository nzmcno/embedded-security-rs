# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings (above all a weak algorithm that is rated acceptable or not reported), wrong negotiation results, unescaped peer text in `Debug`/`Display`. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
