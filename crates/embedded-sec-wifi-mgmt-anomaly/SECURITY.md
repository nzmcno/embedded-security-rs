# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or evadable findings, state exhaustion, information leakage through `Debug`/`Display` (MAC addresses, SSIDs). This package is for authorized defensive analysis only and is strictly receive-only; requests for offensive features (deauthentication, injection, containment by transmission) are out of scope.
