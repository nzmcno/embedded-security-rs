# Security policy

This package (`embedded-sec-suit-manifest-inspect`) is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, an answer that says "seen" or "nothing open" where it should say "unknown", information leakage through `Debug`/`Display`. That signatures are not verified is documented behaviour, not a vulnerability. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
