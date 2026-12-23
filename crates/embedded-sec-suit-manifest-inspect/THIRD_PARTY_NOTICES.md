# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `sha2` | optional (feature `sha2`) and dev | `0.10.9`, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read |
| `proptest` | dev only | `1`, `default-features = false`, `std` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13; its archive has no NCSA text file |

The default build has no dependencies. `sha2` pulls further RustCrypto crates
and `generic-array`, which is MIT only.

## Expected transitive set of `sha2` 0.10.9 without default features

Derived on 2026-12-23 from the manifests in the crates.io archives of the versions
below. The licence files of these versions were compared with the texts in this
package: the permission texts are the same. This is not a resolved lock file.
Run `cargo tree -e normal,build --features sha2` during validation (NOT_RUN) and
look again if another version or crate appears.

| Crate | Version | SPDX | When pulled |
|---|---|---|---|
| `digest` | 0.10.7 | MIT OR Apache-2.0 | always |
| `block-buffer` | 0.10.4 | MIT OR Apache-2.0 | always |
| `crypto-common` | 0.1.7 | MIT OR Apache-2.0 | always |
| `generic-array` | 0.14.7 (pinned by `crypto-common`) | MIT | always |
| `typenum` | 1.20.1 | MIT OR Apache-2.0 | always |
| `cfg-if` | 1.0.5 | MIT OR Apache-2.0 | always |
| `version_check` | 0.9.5 | MIT/Apache-2.0 (old spelling of OR) | build script of `generic-array`, not linked |
| `cpufeatures` | 0.2.17 | MIT OR Apache-2.0 | x86, x86_64 and aarch64 only, so not on ESP32 |
| `libc` | 0.2.191 | MIT OR Apache-2.0 | aarch64 Linux, Android and Apple hosts, loongarch64 Linux |

A binary with the feature `sha2` must carry the MIT notice of `generic-array`
(Copyright (c) 2015 Bartłomiej Kamiński) and the notices of the others under the
licence that is chosen.

## Specifications consulted (cited, not copied)

- draft-ietf-suit-manifest-38, draft-ietf-suit-trust-domains-12,
  draft-ietf-suit-update-management-17, draft-ietf-suit-firmware-encryption-26.
- RFC 8032, RFC 8230, RFC 8812, RFC 8949 (CBOR), RFC 9019, RFC 9052 (COSE), RFC 9053,
  RFC 9124, RFC 9864, RFC 9964.
- IANA registry "COSE Algorithms", copy of 2026-12-23: numbers, names and the
  "Recommended" column.

The CDDL and the examples of the drafts are code components under the Revised
BSD License (IETF Trust Legal Provisions). None of them is in this package. Test
data is synthetic. The draft's examples were only used to check by hand which
bytes a digest covers.

## Crates read only to assess the gap (no code used)

`dress-up` 0.1.1, `suit_validator` 0.1.3, `taylor` 0.2.2, `brody` 0.1.1,
`cose_minicbor` 0.1.1, `manny` 0.1.0, `pamoja-update` 0.2.1, `minicbor` 2.3.1,
`cbor2` 1.3.1, `ciborium-ll` 0.2.2. Details: `../../specifications/suit-manifest-inspect.md`.
