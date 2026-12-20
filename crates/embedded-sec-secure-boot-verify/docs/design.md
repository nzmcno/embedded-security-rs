# Design

See `../../../specifications/secure-boot-verify.md` (authoritative).

## Problem
Offline verification that a supplied ESP image is signed per Secure Boot v2 and that the signing
key matches an eFuse key digest — with established crypto crates and correct ESP byte orders.

## Non-goals
Signing, key generation, eFuse access, revocation, anti-rollback, image header parsing, flash
decryption, Secure Boot v1, ECDSA P-192/P-384, RSA sizes other than 3072, hardware acceleration.

## Evidence of gap (links, date checked 2026-12-19)
- `espsign` 0.1.0 https://crates.io/crates/espsign — rust-version 1.82 (> 1.81), async I/O + alloc, first slot only.
- `embedded-sec-secure-boot-block` (sibling) — parser only, by design.
- RustCrypto `rsa` 0.9.10 (rust 1.65) / 0.10.0 (rust 1.87), `p256` 0.13.2 (1.65) / 0.14.0 (1.85) — generic primitives, no ESP format.
- crates.io searches: "secure boot", "esp32 secure boot", "espsecure", "esp signature", "rsa pss verify no_std" (absence not proven).

## Byte order (the core of this adapter)

| Field | Stored | Source (ESP-IDF v6.1.1) | Conversion here |
|---|---|---|---|
| RSA `N` (36..420) | little-endian | `secure_boot_rsa_signature.c` L121–130 | reverse → `BigUint::from_bytes_be` |
| RSA `e` (420..424) | u32 LE | L132–137 (`uint32_t`) | `u32::from_le_bytes` |
| RSA signature (812..1196) | little-endian | L166–169 | reverse → `pss::Signature::try_from(&[u8])` |
| RSA `R` (424..808) | little-endian (assumed) | `rsa_pss.h`, `esp_bignum.c` L117–137 | reverse, compare with `2^6144 mod N` (opt-in) |
| RSA `M'` (808..812) | u32 LE | `rsa_pss.h`, `esp_bignum.c` L97–115 | `N·M' ≡ -1 mod 2^32` (opt-in) |
| ECDSA X, Y (37..101) | little-endian each | `esp32c6/rom/secure_boot.h` L100; `secure_boot_ecdsa_signature.c` L74–79 | reverse → SEC1 `04‖X‖Y` |
| ECDSA r, s (101..165) | little-endian each | `secure_boot.h` L102; `secure_boot_ecdsa_signature.c` L95–100 | reverse → `Signature::from_slice(r‖s)` |
| image digest, key digest | byte strings | — | none |

Verification is over the **prehashed** image digest: `psa_verify_hash(..., image_digest, 32, ...)`
(`secure_boot_rsa_signature.c` L172–174, `secure_boot_ecdsa_signature.c` L103–105). In RustCrypto
terms: `PrehashVerifier::verify_prehash(digest, sig)` on `rsa::pss::VerifyingKey<Sha256>` (salt 32;
PSA `PSA_ALG_RSA_PSS` requires salt = hash length on verify) and on `p256::ecdsa::VerifyingKey`.

## Public API
`verify_image`, `verify_prehashed`, `verify_sector_prehashed`, `ImageHasher`, `image_digest`,
`key_digest`, `verify_against_efuse_digest`, `VerifyOptions`, `Verified`, `SectorVerified`,
`Scheme`, `Error`, `crc32_iso_hdlc`; modules `layout` (constants), `assemble` (BE → ESP block),
`rsa_pss` (`verify_rsa3072_pss_sha256_prehash`, `montgomery_params`), `ecdsa_p256`
(`verify_p256_sha256_prehash`).

API notes (rsa 0.9.10, read from crate source): `RsaPublicKey::new(BigUint, BigUint)` checks
`n.bits() ≤ 4096`, `e` fits u64, `e < n`, `n` odd, `e` odd, `2 ≤ e ≤ 2^33-1`;
`pss::VerifyingKey::<D>::new_with_salt_len(key, 32)`; `impl PrehashVerifier<Signature> for
VerifyingKey<D> where D: Digest + FixedOutputReset` → `verify_digest` rejects `sig ≥ n` or
`sig_len ≠ key size`, then EMSA-PSS-VERIFY with the exact salt length (`hashed.len()` must be 32).
`pss::Signature: TryFrom<&[u8]>` never fails. `rsa::signature` re-exports `signature` 2.2
(`hazmat::PrehashVerifier` is unconditional). p256 0.13.2: `ecdsa::VerifyingKey::from_sec1_bytes`,
`Signature::from_slice` (rejects r or s zero / ≥ n), `PrehashVerifier<Signature<C>>` (no low-S rule).

## Invariants
- Check order: magic → CRC → version → curve → feature → digest (constant time) → modulus bits
  → exponent policy → precomputed (opt-in) → public-key verification. Matches ESP-IDF's
  `validate_signature_block` (magic+CRC, then scheme) and the guide's "image digest, then RSA-PSS".
- `Verified` only after successful verification; it carries the key digest, never a trust claim.
- Big-endian KAT path and ESP block path share `verify_rsa3072_pss_sha256_prehash` /
  `verify_p256_sha256_prehash`.
- No panicking operations on input: fixed arrays, `get`/`first_chunk`, constant offsets, checked
  arithmetic; BigUint `%` only after the modulus top bit is verified.

## Resource limits (estimates)
See README. Stack copies: modulus + signature BE (768 B) + R comparison (768 B, opt-in);
ECDSA: 65 + 64 + 4×32 B.

## Error model
`Error` (18 variants, `Copy + Eq + Hash`, `#[non_exhaustive]`). RustCrypto errors are mapped to
`RsaKeyRejected`, `EcdsaKeyRejected` or `SignatureInvalid` without payloads (RustCrypto errors are
opaque by design).

## Dependencies and features
`rsa` (default, implies `alloc`), `ecdsa`; `sha2` 0.10, `subtle` 2.5 always; `zeroize < 1.9` as a
resolver cap. MSRV pins documented in `Cargo.toml`. Not a path dependency on the sibling crate
(the CRC and offsets are duplicated deliberately so the package stays splittable).

## Threat model
Adversary controls image and block bytes. Mitigations: verification by reviewed crates; explicit
trust step; constant-time digest comparisons; no panics; work bounded by one hash pass and at most
three public-key operations (`verify_sector_prehashed`). RUSTSEC-2023-0071 concerns private-key
operations only (see SECURITY.md). Divergences from the device: (1) stricter — this crate rejects a
stored-digest mismatch that ESP-IDF's app-side check would not notice; (2) the `R`/`M'` fields are
not checked by default, so a block with inconsistent precomputed values could verify here and fail
on the ROM (safe direction: the device is stricter).

## Open questions
- Confirm byte order and the `R`/`M'` convention against an `espsecure`-signed image (validation
  phase), then consider defaulting `check_rsa_precomputed` to `true`.
- Whether the ESP32-S3 ROM enforces exponent 65537 (we default to it as policy).
- ECDSA P-192 (ESP32-C2) and P-384 (newer chips, SHA-384 digests) support.
- Upgrade to `rsa` 0.10 (RUSTSEC fix) once the repository MSRV reaches 1.87.
