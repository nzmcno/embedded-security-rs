# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| sha2 | normal | 0.10.9, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read on docs.rs |
| subtle | normal | 2.5, `default-features = false` (API checked in 2.6.1) | BSD-3-Clause | https://github.com/dalek-cryptography/subtle | 2026-12-19, local `subtle-2.6.1/Cargo.toml` |
| sha1 | optional (`legacy-sha1`) | 0.10.6, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.6 read on docs.rs |
| digest (transitive) | transitive | ^0.10.7 | MIT OR Apache-2.0 | https://github.com/RustCrypto/traits | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.7 read on docs.rs |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |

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

## Expected transitive set (unresolved until `cargo tree` is run)

Added by followup-02 on 2026-12-19. Sources: the crates.io API. `/api/v1/crates/<name>/versions`
gave the per-version `license` and `rust_version` fields. `/api/v1/crates/<name>/<version>/dependencies`
gave the dependency edges and features. This is the **expected** set, derived from published
manifests for `sha2` 0.10.9, `subtle` (direct, listed above) and optional `sha1` 0.10.x, all with `default-features = false`. It is not a resolved lock file and stays **unresolved until**
`cargo tree -e normal,build --all-features` is run (NOT_RUN). The SPDX values below are crates.io metadata.
The LICENSE files at the resolved versions were not inspected, so they count as UNVERIFIED under
`standards/licensing.md`. All values are permissive.

| Crate | Requirement (resolved version unknown) | SPDX (crates.io) | Declared `rust-version` | When pulled |
|---|---|---|---|---|
| digest | `^0.10.7` (latest 0.10.x: 0.10.7) | MIT OR Apache-2.0 | none | always (default feature `core-api`, which enables `block-buffer`) |
| block-buffer | `^0.10` via digest `core-api` (latest 0.10.x: 0.10.4) | MIT OR Apache-2.0 | none | always |
| crypto-common | `^0.1.3` via digest (latest 0.1.x: 0.1.7) | MIT OR Apache-2.0 | none | always |
| generic-array | `^0.14` (crypto-common 0.1.7 pins `=0.14.7`; 0.14.9 is the latest 0.14.x) | MIT (MIT only, not dual) | none | always |
| typenum | `^1.12`/`^1.14` (latest 1.20.1) | MIT OR Apache-2.0 | 1.41.0 (1.20.1) | always |
| version_check | `^0.9` build-dependency of generic-array (latest 0.9.5) | MIT/Apache-2.0 (legacy form of MIT OR Apache-2.0) | none | build script only, not linked |
| cfg-if | `^1.0` (latest 1.0.5) | MIT OR Apache-2.0 | 1.32 (1.0.5) | always |
| cpufeatures | `^0.2` (latest 0.2.x: 0.2.17; 0.3.x declares 1.85 but is outside the requirement) | MIT OR Apache-2.0 | none (0.2.17) | only for `target_arch` x86, x86_64 or aarch64 (host builds); not pulled for xtensa, riscv32 or thumbv7em |
| libc | `^0.2.155` via cpufeatures 0.2.17 (latest 0.2.191) | MIT OR Apache-2.0 | 1.65 (0.2.191) | only on aarch64 Linux/Android/Apple and loongarch64 Linux hosts |

`sha1` 0.10.x (feature `legacy-sha1`) has the same edges as `sha2` 0.10.9: `cfg-if`, `cpufeatures`
(host arches only) and `digest` `^0.10.7`. It adds no new crates. The latest 0.10.x on crates.io is
0.10.7 (2026-07-10), which also declares no `rust-version` and is MIT OR Apache-2.0.
`digest`'s own optional `subtle` dependency (feature `mac`) stays off. `subtle` appears only as this
crate's direct dependency. Also not expected: `const-oid`, `blobby`, `rand_core`, `sha2-asm`,
`sha1-asm`, and `serde`/`zeroize` (generic-array optional features). Binary distributions must keep
the MIT copyright notice of each crate above. That includes `generic-array`, which is MIT only, and
also the BSD-3-Clause notice of `subtle`.
