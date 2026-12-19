# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect classification or findings, information leakage through `Debug`/`Display` or exports. Findings reflect advertised configuration only and must not be used as proof of an AP's actual security. This package is for authorized defensive analysis of supplied, receive-only data; requests for offensive features (handshake capture, PMKID or password attacks, deauthentication, downgrade attacks) are out of scope.
