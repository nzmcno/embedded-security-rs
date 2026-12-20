# embedded-sec-secure-boot-verify

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Offline cryptographic verification of **ESP Secure Boot v2** signature blocks for supplied
images, built on established RustCrypto crates. An authorised assessor, an OTA pipeline or a
release check can answer: *is this image signed by the key in its signature block, and is that
key one of the key digests in the device's eFuse?* It is the verification counterpart of the
structural, verification-free `embedded-sec-secure-boot-block` parser; it implements no
cryptographic primitive.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (`alloc` needed by the default `rsa` feature) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (edition 2021) |

## What is checked (in this order)

1. magic `0xE7` → CRC-32/ISO-HDLC of bytes 0..1196 → version (`0x02` RSA, `0x03` ECDSA)
   → ECDSA curve id (`2` = P-256) → scheme feature enabled;
2. **constant-time** comparison (`subtle`) of the stored image digest with SHA-256 of the image;
3. RSA: modulus exactly 3072 bits → exponent policy (default `65537`) → optional precomputed
   `R`/`M'` consistency → **RSASSA-PSS** (SHA-256, MGF1-SHA-256, salt 32) via
   `rsa::pss::VerifyingKey<Sha256>` + `PrehashVerifier` with the image digest as mHash;
   ECDSA: **P-256** via `p256::ecdsa::VerifyingKey` + `PrehashVerifier`;
4. trust (separate, explicit): key digest = SHA-256 of bytes 36..812 (RSA) / 36..101 (ECDSA)
   compared in constant time with an eFuse digest (32 bytes, or the 16-byte ESP32-C2 form).

## Features

| Feature | Default | Effect |
|---|---|---|
| `rsa` | yes | RSA-3072-PSS via `rsa` 0.9.10 (`default-features = false`); implies `alloc` |
| `ecdsa` | no | ECDSA P-256 via `p256` 0.13.2 (`default-features = false, features = ["ecdsa"]`); heap-free |
| `alloc` | via `rsa` | no API of its own |
| `std` | no | implies `alloc`; no API of its own |

`sha2` 0.10 and `subtle` 2.5+ are always used. Without a scheme feature, blocks of that scheme
return `Error::SchemeNotEnabled`; key digests still work.

## Example

```rust,ignore
use embedded_sec_secure_boot_verify::{
    verify_image, verify_against_efuse_digest, verify_sector_prehashed, image_digest, VerifyOptions,
};

// `image`: every byte before the 4 KiB-aligned signature sector (padding included).
// `sig_block`: &[u8; 1216] at the start of the sector.
let verified = verify_image(image, sig_block, &VerifyOptions::default())?; // signed by the block's key
verify_against_efuse_digest(sig_block, &efuse_key_digest)?;                // ... and that key is trusted

// Or, like ESP-IDF's app-side verifier, try all three slots against trusted digests:
let found = verify_sector_prehashed(&image_digest(image), sector, &[digest0, digest1], &VerifyOptions::default())?;
```

Streaming: `ImageHasher::new()`, `update(chunk)`, then `verify(sig_block, &opts)`.
See `examples/verify_dump.rs`.

## Resource use (estimates, not measurements)

- Stack: ~1.2 KiB of local big-endian copies (modulus, signature) plus RustCrypto internals;
  `[u8; 1216]` blocks are borrowed, not copied.
- Heap (`rsa`): `num-bigint-dig` temporaries for one 3072-bit modular exponentiation with a
  small exponent — a few KiB; `check_rsa_precomputed` adds a 6145-bit reduction.
- ECDSA-only build (`--no-default-features --features ecdsa`): no heap.
- Time: one SHA-256 pass over the image + one public-key operation per verified slot.

## Limitations and unsupported cases

- RSA-3072 and ECDSA P-256 only. Secure Boot v1, ECDSA P-192 (ESP32-C2 ROM option), ECDSA
  P-384 / SHA-384 images and other RSA sizes are rejected (`UnsupportedCurve`,
  `UnsupportedVersion`, `RsaModulusSize`).
- Locating the signature sector (image header parsing, partition tables) is the caller's job.
  The image passed in must be the padded content ESP-IDF hashes; by default its length must be a
  multiple of 4096.
- This crate rejects a block whose stored image digest differs from the computed one even if the
  signature is valid for the computed digest. The ESP-IDF guide requires both; ESP-IDF's
  application-side verifier (`secure_boot_signatures_app.c`) only verifies the signature.
- `R`/`M'` consistency checking is off by default; the convention (`R = 2^6144 mod N`,
  `M' = -N^-1 mod 2^32`, little-endian) comes from ESP-IDF's `esp_bignum.c` and has not been
  confirmed against an `espsecure`-signed image.
- No real signed ESP image has been verified yet; all known answers are Wycheproof vectors
  re-encoded into ESP blocks. No hardware acceleration; no eFuse access.
- `rsa` 0.9.x carries RUSTSEC-2023-0071 (private-key timing; not used here). See `SECURITY.md`.

## Reused crates vs. new code

- **Reused** (all cryptography): `rsa` 0.9.10 (PSS verification, big integers), `p256` 0.13.2
  (ECDSA), `sha2` 0.10 (SHA-256), `subtle` 2.x (constant-time equality).
- **New**: ESP block layout and byte-order adaptation (little-endian ↔ RFC 8017/SEC 1
  big-endian), check ordering and policy, trusted-slot selection, block assembly helpers for
  fixtures, a 20-line non-cryptographic CRC-32 (duplicated from the sibling crate to stay
  self-contained), Montgomery-parameter consistency check (plain integer arithmetic).
- Not wrapped: `espsign` 0.1.0 (MSRV 1.82, async + `alloc`, first slot only).

## License

Licensed under either of MIT or Apache-2.0 at your option.
