# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| `sha2` | optional (feature `sha2`) and dev | `0.10.9`, `default-features = false` | MIT OR Apache-2.0 | https://github.com/RustCrypto/hashes | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.10.9 read |
| `proptest` | dev only | `1`, `default-features = false`, `std` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| `libfuzzer-sys` | fuzz harness only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13; its archive has no NCSA text file |

The default build has no dependencies. `sha2` pulls further RustCrypto crates
(`digest` 0.10 and what it needs) and `generic-array`, which is MIT only. The
transitive set was not resolved: run `cargo tree -e normal --features sha2`
during validation and check the licence of each entry.

## Specifications consulted (cited, not copied)

- draft-ietf-suit-manifest-38, draft-ietf-suit-trust-domains-12,
  draft-ietf-suit-update-management-17, draft-ietf-suit-firmware-encryption-26.
- RFC 8949 (CBOR), RFC 9019, RFC 9052 (COSE), RFC 9124, RFC 9864.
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
