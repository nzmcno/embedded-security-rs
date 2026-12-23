# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Never attach a real core dump to a report or an issue: it can contain keys and passwords. Use a synthetic image.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings (above all a dump reported as absent or harmless), and captured memory leaking through `Debug`, `Display` or return values. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
