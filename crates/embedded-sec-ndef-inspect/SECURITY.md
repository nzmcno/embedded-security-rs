# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports. This package is for authorized defensive analysis only; requests for offensive features are out of scope.

Package-specific notes:

- Payloads of watch-listed media types (default: Wi-Fi Simple Configuration
  `application/vnd.wfa.wsc`, Bluetooth OOB) are never parsed. Do not add code
  that decodes or exports credentials from them.
- `Debug` of `Record`, `TextRecord`, `UriRecord` and `Tlv` must keep redacting
  content; findings must keep carrying only codes and indices.
- Tag bytes are adversarial input: any panic, out-of-bounds read or unbounded
  loop is a vulnerability.
