# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: panics, reads out of bounds, unbounded work, a frame that is judged better than it is, a missing finding for something that cannot be judged, and leaks of meter addresses, session numbers or message counters through `Debug` or `Display`. This package only looks at supplied frames. Requests for sending, replay, key recovery or decryption are out of scope.
