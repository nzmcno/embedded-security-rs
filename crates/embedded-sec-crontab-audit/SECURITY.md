# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real crontab in a report; it shows accounts, hosts, sometimes passwords, and the way to root on a device.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, text from the input in `Debug`, `Display` or findings. Vulnerabilities of cron programs themselves belong to their maintainers. This package is for authorized defensive analysis only; requests for offensive features, such as how a line is misused, are out of scope.
