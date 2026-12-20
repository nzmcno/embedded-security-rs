# reviewer-24: independent static review (2026-12-19)

Method: static reading only. No cargo, rustc, tests, examples or scripts were run. No
state-changing git commands were used. Validation stays NOT_RUN. Compile confidence is an
estimate, not a compilation result.

Upstream facts were read through the web fetch tool from these sources:

- RustCrypto `rsa` v0.9.10 source (GitHub tag).
- `p256` 0.13.2 and `ecdsa` 0.16.9 source (docs.rs).
- ESP-IDF v6.1.1 (Apache-2.0).
- Wycheproof `testvectors_v1` at commit cb2308fa39a7451e03405ef4796d62dc9924d82d.
- The `generic-array` 0.14.7 local registry source.

Coordinator note: the crate has no `&b"x"[..]` in a const or static initialiser.

## embedded-sec-secure-boot-verify

Files read:

- `Cargo.toml`, `README.md`, `CHANGELOG.md`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`,
  `THIRD_PARTY_NOTICES.md`, `docs/{design,validation}.md`
- `src/{lib,error,crc,layout,hashing,verify,rsa_pss,ecdsa_p256,assemble}.rs`
- `tests/{structural,properties,wycheproof_rsa_pss,wycheproof_ecdsa_p256}.rs`,
  `tests/common/{mod,wycheproof}.rs`
- `examples/verify_dump.rs`, `fuzz/Cargo.toml`, `fuzz/fuzz_targets/verify_block.rs`

| Location | Issue | Status |
|---|---|---|
| `src/layout.rs:145` `field<'a, const N>` (author-flagged) | `'a` is late-bound. Calls give only the const argument (`field::<4>`, `field::<CRC_COVERED_LEN>`), which is allowed; E0794 applies only when lifetime arguments are given explicitly. `get(offset..)` then `first_chunk::<N>()` (1.77) gives `&'a [u8; N]`. | No issue |
| `src/rsa_pss.rs:18-20` imports | `rsa::{BigUint, RsaPublicKey}` and `rsa::signature` are re-exported at the crate root (lib.rs @ v0.9.10). `rsa::pss::{Signature, VerifyingKey}` are re-exported from `pss`. `signature::hazmat::PrehashVerifier` is unconditional in signature 2.x. | Verified |
| `src/rsa_pss.rs:93-98` salt length | `VerifyingKey::new_with_salt_len(key, 32)` stores `salt_len`. `PrehashVerifier` (bound `D: Digest + FixedOutputReset`) calls `verify_digest(..., self.salt_len)`, which rejects `sig >= n` or `sig_len != size`. Then `emsa_pss_verify_salt` checks zero padding and `0x01` at `em_len-h_len-s_len-2`. The salt is enforced exactly and not auto-detected, and `m_hash.len() == h_len` is checked. Wycheproof tcIds 67 (sLen 0) and 71 (sLen 33) are therefore rejected. | Verified |
| `src/rsa_pss.rs:92` `RsaPublicKey::new` | It rejects `bits > 4096`, `e >= n`, an even `n` (InvalidModulus), an even `e`, `e < 2` and `e > 2^33-1`. The unit test `even_modulus_rejected_by_rsa_crate` and the `RsaKeyRejected` docs are correct. | Verified |
| `src/rsa_pss.rs:127-130` BigUint ops | `num-bigint-dig` 0.8.6 has `Shl<usize> for BigUint`, `Rem<&BigUint> for &BigUint`, `from_bytes_be` and `to_bytes_be`. The divisor is non-zero because the top bit is checked first. | Verified |
| `src/ecdsa_p256.rs` | `p256::ecdsa` re-exports `ecdsa_core::signature`, and `VerifyingKey` is gated on the `ecdsa` feature. `from_sec1_bytes` exists, as does `Signature::from_slice`, which needs exactly 64 bytes and makes `from_scalars` reject a zero `r` or `s`. `PrehashVerifier<Signature<C>>` uses `bits2field`, and no low-S rule is visible, which matches the docs. The concrete `&Signature` argument resolves the choice against the `der::Signature` impl. | Verified |
| `Cargo.toml` features | `rsa` with `default-features = false` keeps `alloc` (unconditional `extern crate alloc`), so no extra feature is needed. `p256` `features = ["ecdsa"]` implies `arithmetic`, `ecdsa-core/verifying` and `sha256`. Both `rsa` and `sha2` 0.10 use `digest` 0.10. `zeroize >=1.6,<1.9` is compatible with rsa's `zeroize 1.5` (alloc). | Verified |
| `src/hashing.rs:24,133` | The `GenericArray<u8,U32>` → `[u8;32]` `From` impl exists in generic-array 0.14.7 (`impls.rs` `impl_from!` 32 => U32). | Verified |
| `src/layout.rs` offsets vs ESP-IDF v6.1.1 | RSA layout: magic 0xE7, version 2, digest 4..36, N 36..420 LE, e 420..424 (native u32), R 424..808, M' 808..812, signature 812..1196 LE, CRC 1196..1200 over 0..1196. The ECDSA packed struct (C6 ROM header) is curve 36, point X‖Y 37..101 (each LE), r‖s 101..165 (each LE), padding 1031. The versions come from the `esp_secure_boot.h` enum (2 and 3). The key digests are `sizeof(block.key)` = 776 and `sizeof(ecdsa.key)` = 65 (`secure_boot_signatures_app.c` L95/97). | Verified |
| `src/verify.rs` check order and slot loop | This matches `validate_signature_block` (magic and CRC, version, curve) and the app loop (skip invalid or untrusted, first success wins). The stored-digest check is a documented stricter divergence. | Verified |
| `tests/common/wycheproof.rs` | RSA tcIds 1, 2, 7, 8, 62, 67, 71, 73, 99, 102 and 108 match on comment, msg, result, and the first and last 64 hex characters of each signature. The group has sLen 32 and SHA-256/MGF1-SHA-256, and no case is "acceptable". P1363 tcIds 1, 4, 12, 19, 61 and 62 match in full, and so do wx and wy. The file uses P1363 encoding and the tests decode with `from_slice`, which is correct. All 156 hex lines are 64 characters. | Verified |
| `tests/common/wycheproof.rs:4-5`, `THIRD_PARTY_NOTICES.md:30` | Both said only the RSA modulus lost its leading `00` byte. Upstream `wy` is `00c778…`, and the file stores 32 bytes without that `00`. | Fixed: the note now names both values |
| Tests: hand derivations | Recomputed and consistent: CRC 0xCBF43926, SHA-256("abc"), `bit_length_be` cases, 3064/3066/3071 bits (`n[383] = 0x03` → 3066), the Newton inverse (3→48 bits), `M'` = 1 and `R` = 1 for N = 2^3072−1, e=3 → SignatureInvalid, e=4 → RsaKeyRejected, M' then R mismatch order, and slot selection. | Verified |
| Panics / CT / errors | Library code has no input-derived indexing (only `b[0]` on `[u8;1]`), and the arithmetic is wrapping, saturating or checked. Digest and key-digest comparisons use `subtle`. `Error` has 18 variants, is `#[non_exhaustive]` and `Copy`, and has `Display` and `core::error::Error`. The RUSTSEC-2023-0071 scope is stated correctly: the patched version is `>=0.10.0` (rustsec.org), and only private-key operations are affected. | Verified |
| Open | The `R`/`M'` convention and the `R` LE byte order are unconfirmed. `check_rsa_precomputed` stays off by default. | Open (documented) |
| Open | The ECDSA `key_digest` assumes the C6/H2 65-byte key. ROM layouts that support P-384 may differ. | Open |
| Open | ESP-IDF line citations (for example `esp32c6/rom/secure_boot.h` L89–107) may be a few lines off. The fetch tool reported about L93–109. | Open (minor) |
| Open | proptest uses `default-features = false, features = ["std"]` (no `bit-set`). That `collection::vec` works without it was not confirmed. | Resolved by coordinator source reading: only `bits.rs` uses `bit_set` in proptest 1.12.0 (not compiled) |
| Open | Transitive MSRV under 1.81 (`der`, `pkcs1`, `spki`, `num-bigint-dig`, `libm`) still needs `cargo +1.81 check` and `cargo tree`. | Open |

Definite compile errors found: 0. Fixes made: 1 (documentation and provenance accuracy).
Compile confidence (estimate, not a compilation result): high.
