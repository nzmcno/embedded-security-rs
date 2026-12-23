# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include real PAM files in a report; they show names, secrets and weak points of a device.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, above all an open stack without a finding, and text from the input in `Debug`, `Display` or findings. Vulnerabilities of Linux-PAM or of modules belong to their maintainers. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
