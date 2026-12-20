# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production, and do not
use it as the only gate for installing firmware.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

Scope: acceptance of an image that should be rejected (wrong check order, byte-order mistakes,
missing trust step), parsing robustness (panics, unbounded work), timing leaks in comparisons,
information leakage through `Debug`/`Display`. This package is for authorized defensive analysis
only; signing, key extraction, bypass or downgrade features are out of scope.

## Known advisories in dependencies

- **RUSTSEC-2023-0071 / CVE-2023-49092 ("Marvin attack", `rsa`)**: timing side channel that leaks
  information about an RSA **private** key during private-key operations. Patched in `rsa` >= 0.10.0,
  which requires Rust 1.87 (above this package's 1.81 MSRV), so `rsa` 0.9.10 is used. This package
  performs **only public-key signature verification** and never holds a private key, so the
  advisory's attack does not apply; `cargo audit` will still report it. Revisit when the MSRV can be
  raised to 1.87.

## Security notes for users

- `Verified` means "signed by the key contained in the block". Always also check the key digest
  against eFuse (`verify_against_efuse_digest`) or a trusted list (`verify_sector_prehashed`).
- Digest comparisons are constant-time (`subtle`), although the digests are public values.
- ECDSA verification accepts high-S signatures (standard ECDSA; same as PSA Crypto).
