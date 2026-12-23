# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include the dataset of a real network in a report; it contains the network key.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, wrong polarity of a security policy bit, information leakage through `Debug`/`Display` or exports. Any way to learn a network key or PSKc from an undamaged dataset, or to test a guess against one, through the public API is a vulnerability. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
