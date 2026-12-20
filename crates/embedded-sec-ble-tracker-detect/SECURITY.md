# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production, and do not rely on it as a person's only protection against stalking.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings (missed or false "travelling with you" results, wrong separated/near-owner state), information leakage through `Debug`/`Display` or the public API (addresses, payloads, fragments, salts, location bucket ids), and cross-session linkability of keys.

This package is a privacy-protective detector for authorized, defensive use. Requests to add tracking, locating or identifying of people or tracker owners, long-term identifiers, or any ability to impersonate, clone, spoof or emit tracker advertisements are out of scope and will be declined.
