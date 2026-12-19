# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | normal | 0.10.9, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-19, local `sha2-0.10.9/Cargo.toml` |
| subtle | normal | 2.5, `default-features = false` (API checked in 2.6.1) | BSD-3-Clause | https://github.com/dalek-cryptography/subtle | 2026-12-19, local `subtle-2.6.1/Cargo.toml` |
| sha1 | optional (`legacy-sha1`) | 0.10.6, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-19, crates.io API version metadata (source not inspected locally) |
| digest (transitive) | transitive | ^0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-19, local `digest-0.10.7/Cargo.toml` |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | UNVERIFIED at exact resolved version |

`subtle` is BSD-3-Clause: redistribution in binary form must reproduce its copyright
notice, list of conditions and disclaimer (Copyright (c) 2016-2017 Isis Agora Lovecruft, Henry de Valence; Copyright (c) 2016-2024
Isis Agora Lovecruft; see the crate's LICENSE file). Verify the exact notice text at the
resolved version before distribution.

APIs used (verified against local sources):
- `sha2::{Sha256, Sha512}` type aliases and `digest::Digest::{new, update, finalize,
  digest}` (`sha2-0.10.9/src/lib.rs`, `digest-0.10.7/src/digest.rs`).
- `subtle::ConstantTimeEq for [T]`, `Choice`, `From<Choice> for bool`
  (`subtle-2.6.1/src/lib.rs`).

Specifications consulted (cited, not copied):
- NIST FIPS 180-4, Secure Hash Standard: https://csrc.nist.gov/pubs/fips/180-4/upd1/final
- NIST CSRC example values (SHA-1/SHA-256/SHA-512 "abc", empty string, two-block
  message): https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
