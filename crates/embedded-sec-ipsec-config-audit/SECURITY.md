# Security policy

Experimental. Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real configuration or a secret in a report.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect or missing findings, text from the input in `Debug`, `Display` or findings. Vulnerabilities of strongSwan belong to its maintainers. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
