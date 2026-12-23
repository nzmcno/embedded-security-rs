# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Never attach a real slot dump or signing key to a report or an issue. The trailer of a slot can contain image encryption keys. Use a synthetic image.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings (above all an unsigned or unreadable image reported as signed, or a difference to the bootloader that hides a record), and record contents or keys leaking through `Debug`, `Display` or return values. That the crate does not verify signatures is documented behaviour. This package is for authorized defensive analysis only; requests for offensive features are out of scope.
