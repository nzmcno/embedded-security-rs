# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), missing or wrong findings (above all a plain response without Message-Authenticator that is not reported), and any attribute value that reaches an output, beyond the limit described in the README.

## Deliberately left out

- **No verification of authenticators.** The crate reports whether a Message-Authenticator is there, not whether it is right.
- **No recovery of passwords or keys,** and no help for guessing them. It returns neither the bytes of User-Password, CHAP, MS-CHAP and key attributes nor the authenticators.
- **No shared secret as input.** All of the above would need it. A tool that watches a network should not hold the secret that protects it.
- **Nothing is built or sent.**

These are design decisions, not missing features. Requests to add them, or other offensive features, are out of scope. This package is for authorized defensive analysis only.
