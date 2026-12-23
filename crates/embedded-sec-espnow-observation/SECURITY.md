# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, an unprotected link shown as protected, body octets or full addresses in `Debug`/`Display` output. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package notes: `Finding`, `Link` and `ActionFrame` contain full MAC addresses (personal data). `Debug` and `Display` shorten them; `MacAddr::octets` does not. Anybody nearby can send frames with any address, fill the table (`TrackerStats::evictions`, `not_stored`) and provoke findings. The absence of findings is no proof that a link is safe. This package never transmits.
