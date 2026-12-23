# Security policy

This package (`embedded-sec-avb-vbmeta-inspect`) is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: parsing robustness (panics, unbounded work, out-of-bounds reads), incorrect findings, a clean answer where the image could not be read, image text in `Debug`, errors or findings, advice that can make a device unusable. That signatures are not verified is documented behaviour, not a vulnerability. This package is for authorized defensive analysis only; requests for offensive features, such as patching images to switch verification off, are out of scope.
