# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real configuration or description in a report; it names paths and servers, and may contain keys and tokens.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), a weak text that is reported as fine, wrong advice, text from the input in `Debug`, `Display` or findings. Report vulnerabilities of SWUpdate itself to the SWUpdate project. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
