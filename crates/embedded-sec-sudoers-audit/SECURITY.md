# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real sudoers file or `doas.conf` in a report; it shows names, hosts and the way to root on a device.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, text from the input in `Debug`, `Display` or findings. Vulnerabilities of sudo, sudo-rs and doas themselves belong to their maintainers. This package is for authorized defensive analysis only; requests for offensive features, such as how a program is misused, are out of scope.
