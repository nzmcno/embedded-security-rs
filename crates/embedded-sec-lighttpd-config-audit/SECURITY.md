# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real configuration in a report; it shows names, addresses, secrets and weak points of a device.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, text from the input in `Debug`, `Display` or findings. Vulnerabilities of lighttpd itself belong to its maintainers. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
