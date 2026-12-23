# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real configuration in a report; it contains the private key.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, information leakage through `Debug`, `Display` or findings. Any way to learn a private or preshared key, or to test a guess against one, through the public API is a vulnerability, except for the few published examples. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
