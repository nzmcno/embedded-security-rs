# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities. Do not include a real configuration in a report; it can contain the token of your tenant, a PIN and the names of your servers.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), a weak configuration that is reported as fine, wrong advice, text from the input in `Debug`, `Display` or findings. Report vulnerabilities of Mender itself to the Mender project. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
