# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: a failed or unfinished source that is reported as operational, wrong cutoffs, missed or miscounted samples, panics, information leakage through `Debug`/`Display`. This package is for authorized defensive use only; requests for offensive features are out of scope.

Package note: passing these tests does not show that a source has enough entropy. That a predictable sequence can pass them is a documented property of the published tests, not a vulnerability.
