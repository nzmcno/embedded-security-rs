# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: robustness (panics, unbounded work), incorrect field mapping or findings (a wrong "release mode" or "read-protected" verdict is a security bug), information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; it reports posture and never programs eFuses. Requests for offensive features (bypassing, glitching or otherwise attacking eFuse protections) are out of scope.
