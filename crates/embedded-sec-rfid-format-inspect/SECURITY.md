# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package-specific notes:

- UIDs are identifiers (personal/asset data). `Uid`, `CascadeLevel` and
  `TypeAObservation` `Debug` must stay redacting; findings must never carry
  UID bytes.
- UIDs are not secrets and must not be used for authentication; this crate
  states that in its docs and never encourages UID-based access control.
- Requests to add cloning, emulation, key recovery or attack guidance are out
  of scope and will be declined.
