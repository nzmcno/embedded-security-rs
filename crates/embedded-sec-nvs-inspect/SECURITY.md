# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, information leakage through `Debug`/`Display` or exports (in particular any path that discloses NVS item values, value CRCs or `nvs_keys` key material). This package is for authorized defensive analysis only; requests for offensive features (value extraction, decryption, credential recovery) are out of scope.

Do not attach real NVS dumps to reports: they may contain Wi-Fi passphrases and other secrets. Reproduce with synthetic data.
