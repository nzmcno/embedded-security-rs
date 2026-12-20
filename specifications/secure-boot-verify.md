# Specification: embedded-sec-secure-boot-verify

| Field | Value |
|---|---|
| Priority | P2 (`firmware-verification-adapter` follow-up) |
| Decision | WRAP — new package `embedded-sec-secure-boot-verify` that adapts the ESP Secure Boot v2 signature-block encoding to established RustCrypto verifiers (`rsa` 0.9.10, `p256` 0.13.2, `sha2` 0.10, `subtle` 2.5+). No new cryptography. |
| Target | PORTABLE_NO_STD (`#![no_std]`; `alloc` required by the default `rsa` feature; the `ecdsa`-only build is heap-free) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-26 |
| Date checked | 2026-12-19 |

## Problem

`embedded-sec-secure-boot-block` (agent-23) inventories the RSA Secure Boot v2 signature
sector but deliberately performs **no** signature verification. An authorised assessor (or
an OTA pipeline, or a host-side release check) needs to answer the second question offline:
*is this supplied image actually signed by the key in the block, and is that key one of the
key digests burned into eFuse?* — using established, reviewed crypto crates rather than new
primitives, and with the ESP-specific byte orders handled correctly.

## Non-goals

- No signing, key generation, eFuse reading/programming, key revocation, or anti-rollback.
- No new cryptographic primitive (RSA, PSS/MGF1, SHA-256, ECDSA all come from RustCrypto;
  the only in-house algorithm is the non-cryptographic CRC-32 integrity check, as in the
  sibling crate).
- No ESP image header parsing or location of the signature sector inside a flash dump
  (`firmware-metadata` / caller). No flash decryption.
- No Secure Boot v1, no ECDSA P-192 (ESP32-C2 ROM option), no ECDSA P-384 / SHA-384
  images (newer chips, different block layout), no RSA sizes other than 3072 bits.
- No hardware-accelerated verification (`esp-hal::rsa`) — HARDWARE_REQUIRED, future adapter.

## Evidence of gap

Candidate comparison (checked 2026-12-19, crates.io API `rust_version` field):

| Crate | Version | URL | License | MSRV | What it does | What is missing |
|---|---|---|---|---|---|---|
| espsign | 0.1.0 | https://crates.io/crates/espsign | MIT OR Apache-2.0 | **1.82** | RSA SBv2 signer/verifier over async I/O (rsa 0.9) | MSRV above 1.81; `alloc` + async; first slot only; no eFuse/trusted-digest selection; no ECDSA; can panic on small buffers (agent-23 review) |
| embedded-sec-secure-boot-block | 0.1.0 (sibling) | `crates/embedded-sec-secure-boot-block` | MIT OR Apache-2.0 | 1.81 | heap-free structural parser, 3 slots | no verification by design |
| rsa | 0.9.10 | https://crates.io/crates/rsa | MIT OR Apache-2.0 | 1.65 | RSASSA-PSS `pss::VerifyingKey<D>` + `PrehashVerifier` | nothing ESP-specific (byte order, block layout, key digest) — reused |
| rsa | 0.10.0 | same | MIT OR Apache-2.0 | 1.87 | constant-time `crypto-bigint` backend (fixes RUSTSEC-2023-0071) | MSRV above 1.81 → not used |
| p256 | 0.13.2 | https://crates.io/crates/p256 | Apache-2.0 OR MIT | 1.65 | ECDSA P-256 verify, `PrehashVerifier` | — reused (0.14.0 needs 1.85) |
| p192 | 0.13.0 | https://crates.io/crates/p192 | Apache-2.0 OR MIT | 1.65 | P-192 | not used (P-192 out of scope; dropped from ESP-IDF v6.1.1 app-side verifier) |
| sha2 | 0.10.9 | https://crates.io/crates/sha2 | MIT OR Apache-2.0 | edition 2018 | SHA-256 | — reused (0.11 needs 1.85+) |
| subtle | 2.6.1 | https://crates.io/crates/subtle | BSD-3-Clause | edition 2018 | constant-time equality | — reused |

crates.io searches "secure boot", "esp32 secure boot", "espsecure", "esp signature",
"rsa pss verify no_std" (2026-12-19) found only `espsign` for this format. Absence is not proof.

### Format and byte-order facts (Apache-2.0 ESP-IDF, tag v6.1.1, consulted for facts only)

- Docs: https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/secure-boot-v2.html
  (v6.1.1; "Signature Block Format": PSS with SHA-256, MGF1, salt length 32, trailer 0xBC;
  image digest = "SHA-256 hash of only the image content, not including the signature block";
  key digest over the 776 bytes at offset 36..812; verification steps: key digest vs eFuse,
  image digest vs block, RSA-PSS over the image digest).
- `components/bootloader_support/src/secure_boot_v2/secure_boot_rsa_signature.c` @ v6.1.1:
  - L121–130 "Convert modulus from little-endian to big-endian" → **N is stored little-endian**
    (`n_be[i] = key.n[383 - i]`).
  - L132–137 `e` is a native `uint32_t` (little-endian on the chip) → **e is u32 LE**.
  - L166–169 "Signature needs to be byte swapped into BE representation" → **signature stored
    little-endian**.
  - L172–174 `psa_verify_hash(key, PSA_ALG_RSA_PSS(PSA_ALG_SHA_256), image_digest, 32, sig_be, 384)`
    → verification is over the **prehashed image digest** (PSS mHash = image digest).
  - PSA Crypto API 1.1 §`PSA_ALG_RSA_PSS`: verification requires salt length == hash length
    (32), MGF1 with the same hash — https://arm-software.github.io/psa-api/crypto/1.1/api/ops/sign.html
- `components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_bootloader.c` @ v6.1.1:
  L33–41 digest over `ALIGN_UP(length, FLASH_SECTOR_SIZE)` bytes; L49 signature sector at
  `src_addr + padded_length`; L63–73 block valid iff magic 0xE7 and CRC, then version == scheme.
- `components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_app.c` @ v6.1.1:
  L240–284 each of the 3 blocks is validated, its key digest (SHA-256 of `key` / `ecdsa.key`)
  is compared with **any** trusted digest, and only trusted blocks are verified; first success wins.
- `components/esp_rom/esp32s3/include/esp32s3/rom/rsa_pss.h` @ v6.1.1: `ets_rsa_pubkey_t { n[384]; uint32_t e; rinv[384]; uint32_t mdash; }`.
- `components/mbedtls/port/bignum/esp_bignum.c` @ v6.1.1: L97–115 `M' = -N^-1 mod 2^32`; L117–137
  `Rinv = 2^(2·bits) mod N`. **Assumption**: the ROM block's `rinv`/`mdash` follow the same
  RSA-peripheral convention and are stored little-endian; checked only when
  `VerifyOptions::check_rsa_precomputed` is set (default off) until confirmed on a real image.
- ECDSA (ESP32-C6 etc.): `components/esp_rom/esp32c6/include/esp32c6/rom/secure_boot.h` @ v6.1.1
  L89–107 (packed: `curve_id` u8 @36, `point[64]` "X followed by Y (both little-endian)" @37,
  `signature[64]` "r followed by s (both little-endian)" @101, padding[1031], CRC @1196 covering
  all preceding bytes regardless of version); `esp32c6/rom/ecdsa.h` `ECDSA_CURVE_P192 = 1`,
  `ECDSA_CURVE_P256 = 2`; `secure_boot_ecdsa_signature.c` L74–79 / L95–100 reverse X, Y, r, s
  from LE to BE; L103–105 verify over the image digest. Docs:
  https://docs.espressif.com/projects/esp-idf/en/stable/esp32c6/security/secure-boot-v2.html
  (version byte 0x03, curve id 2 = NIST256p). Key digest = SHA-256 over `ecdsa.key` = bytes 36..101 (65).
- `components/bootloader_support/include/esp_secure_boot.h` @ v6.1.1 L41–45: on ESP32-C2 the eFuse
  key digest is the first 16 bytes of the SHA-256 (`ESP_SECURE_BOOT_KEY_DIGEST_LEN = 32/2`).
- GPL-2.0 esptool/espsecure was **not** read.

## Public API (sketch)

```rust,ignore
pub const BLOCK_LEN: usize = 1216;          // also MAGIC, VERSION_RSA = 2, VERSION_ECDSA = 3,
pub const SECTOR_ALIGN: usize = 4096;       // CURVE_ID_P256 = 2, DIGEST_LEN = 32, RSA_LEN = 384, ...

pub enum Scheme { Rsa3072Pss, EcdsaP256 }                  // #[non_exhaustive]
pub struct VerifyOptions {                                  // #[non_exhaustive], Default
    pub require_sector_aligned_image: bool,                 // default true
    pub required_rsa_exponent: Option<u32>,                 // default Some(65_537)
    pub check_rsa_precomputed: bool,                        // default false
}
pub struct Verified { pub scheme: Scheme, pub image_digest: [u8; 32], pub key_digest: [u8; 32] }
pub struct SectorVerified { pub slot: usize, pub verified: Verified }

pub fn image_digest(image: &[u8]) -> [u8; 32];
pub fn key_digest(sig_block: &[u8; BLOCK_LEN]) -> Result<[u8; 32], Error>;
pub fn verify_against_efuse_digest(sig_block: &[u8; BLOCK_LEN], efuse_digest: &[u8]) -> Result<(), Error>; // 32 or 16 bytes
pub fn verify_image(image: &[u8], sig_block: &[u8; BLOCK_LEN], opts: &VerifyOptions) -> Result<Verified, Error>;
pub fn verify_prehashed(image_digest: &[u8; 32], sig_block: &[u8; BLOCK_LEN], opts: &VerifyOptions) -> Result<Verified, Error>;
pub fn verify_sector_prehashed(image_digest: &[u8; 32], sector: &[u8], trusted: &[[u8; 32]], opts: &VerifyOptions) -> Result<SectorVerified, Error>;
pub struct ImageHasher; // new, update, bytes_hashed, finalize, verify(self, sig_block, opts)

pub mod assemble {      // byte-layout helpers, big-endian inputs -> ESP little-endian block + CRC
    pub struct RsaBlockParts<'a>; pub fn assemble_rsa_block(&RsaBlockParts) -> [u8; BLOCK_LEN];
    pub struct EcdsaP256BlockParts<'a>; pub fn assemble_ecdsa_p256_block(&EcdsaP256BlockParts) -> [u8; BLOCK_LEN];
}
#[cfg(feature = "rsa")] pub mod rsa_pss {
    pub fn verify_rsa3072_pss_sha256_prehash(modulus_be: &[u8; 384], exponent: u32, digest: &[u8; 32], signature_be: &[u8; 384]) -> Result<(), Error>;
    pub fn montgomery_params(modulus_be: &[u8; 384]) -> Result<MontgomeryParams, Error>;
}
#[cfg(feature = "ecdsa")] pub mod ecdsa_p256 {
    pub fn verify_p256_sha256_prehash(x_be: &[u8; 32], y_be: &[u8; 32], digest: &[u8; 32], r_be: &[u8; 32], s_be: &[u8; 32]) -> Result<(), Error>;
}
```

## Input/output formats

Input: the image content exactly as hashed by ESP-IDF (all bytes before the 4 KiB-aligned
signature sector, padding included) and either one 1216-byte block or the signature sector
(≥ 3648 bytes; blocks at 0, 1216, 2432). Output: typed `Verified` / `Error`.

Block layout (RSA, version 2): magic 0 · version 1 · reserved 2..4 · image digest 4..36 ·
N (LE) 36..420 · e (u32 LE) 420..424 · R (LE, assumed) 424..808 · M′ (u32 LE) 808..812 ·
signature (LE) 812..1196 · CRC-32/ISO-HDLC (u32 LE) of 0..1196 at 1196..1200 · zero padding.
ECDSA P-256 (version 3): curve id 36 · X (LE) 37..69 · Y (LE) 69..101 · r (LE) 101..133 ·
s (LE) 133..165 · reserved 165..1196 · CRC 1196. Offsets match `embedded-sec-secure-boot-block`'s
`block.rs` table (RSA).

## Invariants

- Check order (fail fast, cheapest first): magic → CRC → version/scheme → curve id (ECDSA) →
  feature enabled → **constant-time** image-digest comparison → modulus size (exactly 3072 bits)
  → exponent policy → optional precomputed check → RSA-PSS / ECDSA verification. A digest
  mismatch is reported before any public-key operation.
- The block path and the big-endian path call the same verification function after reversing
  bytes, so known-answer vectors in big-endian form exercise the image code path.
- `Verified` is only produced after cryptographic verification succeeded. It means "signed by the
  key in the block"; trust additionally requires a key-digest match (`verify_against_efuse_digest`
  or `verify_sector_prehashed` with trusted digests).
- No panics: fixed-size arrays, `first_chunk`/`get`, checked arithmetic; `%` only after the
  modulus is proven non-zero (3072-bit top bit set).

## Resource limits (estimates, not measurements)

- Stack: ~1.2 KiB of local copies (modulus + signature BE buffers) plus RustCrypto internals.
- Heap (`rsa` feature): `num-bigint-dig` temporaries for one 3072-bit modular exponentiation with
  e = 65537 — a few KiB (estimate); `check_rsa_precomputed` adds a 6145-bit reduction.
- ECDSA-only build: no heap. Work per verify: one SHA-256 over the image (linear) + one public-key op.

## Error model

`Error` (`Copy + Eq + Hash`, `#[non_exhaustive]`, `Display`, `core::error::Error`):
`Truncated{needed,available}`, `BadMagic(u8)`, `CrcMismatch{stored,computed}`,
`UnsupportedVersion(u8)`, `UnsupportedCurve(u8)`, `SchemeNotEnabled(Scheme)`,
`ImageNotSectorAligned{len}`, `ImageDigestMismatch`, `KeyDigestMismatch`,
`InvalidEfuseDigestLength(usize)`, `NoTrustedBlock`, `RsaModulusSize{bits}`,
`RsaExponentNotAllowed(u32)`, `RsaMPrimeMismatch`, `RsaRInverseMismatch`, `RsaKeyRejected`,
`EcdsaKeyRejected`, `SignatureInvalid`.

## Dependencies / features

| Feature | Default | Effect |
|---|---|---|
| `rsa` | yes | RSA-3072 PSS via `rsa` 0.9.10 (`default-features = false`); implies `alloc` |
| `ecdsa` | no | ECDSA P-256 via `p256` 0.13.2 (`default-features = false, features = ["ecdsa"]`) |
| `alloc` | via `rsa` | — |
| `std` | no | implies `alloc` |

Always: `sha2` 0.10 (no default features), `subtle` 2.5 (no default features). `zeroize`
`>=1.6, <1.9` is a version-pin-only optional dependency activated by `rsa`/`ecdsa` so the resolver
does not pick zeroize 1.9 (Rust 1.85) through `rsa`/`elliptic-curve`.

## Licensing rationale

All runtime dependencies are MIT OR Apache-2.0 except `subtle` (BSD-3-Clause), `libm` (MIT),
`generic-array` (MIT), `spin` (MIT) — all permissive. ESP-IDF (Apache-2.0) consulted for facts,
cited by file/line/tag; nothing copied. Wycheproof vectors (Apache-2.0, commit
`cb2308fa39a7451e03405ef4796d62dc9924d82d`) are redistributed in tests with attribution.

## Threat model

Untrusted image and block bytes. Attacker goals: get `Verified` for an image not signed by a
trusted key (prevented by RustCrypto verification + documented key-digest step), crash or hang the
verifier (bounded work, no panics), or exploit timing on digest comparisons (constant-time via
`subtle`; digests are public anyway). RUSTSEC-2023-0071 (Marvin) affects `rsa` private-key
operations; this crate performs only public-key verification. `cargo audit` will still flag
`rsa` 0.9.x; the fixed 0.10 needs Rust 1.87.

## Synthetic examples

Fixtures are Wycheproof public vectors re-encoded into ESP blocks by `assemble_*` (no invented
signatures) plus structurally corrupted copies (magic, CRC, version, curve, digest, modulus top
bit, exponent).

## Acceptance cases

1. Wycheproof RSA-PSS 3072/SHA-256/MGF1-SHA-256/salt 32: valid tcIds 1, 2, 7, 8, 73 verify via
   the BE path and via the assembled ESP block; invalid tcIds 62, 67, 71, 99, 102, 108 fail on both.
2. Wycheproof ECDSA P-256/SHA-256 (P1363): valid tcIds 1, 61, 62; invalid 4, 12, 19 (feature `ecdsa`).
3. BE values stored without reversal are rejected (byte order matters).
4. Bad magic / CRC / version / curve / digest mismatch / modulus top bit clear / exponent policy →
   the specific error, before RSA.
5. `ImageHasher` chunked == one-shot; unaligned image rejected by default, accepted when disabled.
6. eFuse digest: 32-byte match, 16-byte prefix (ESP32-C2) match, other lengths rejected.
7. Sector: the trusted slot is selected; untrusted slots skipped; none → `NoTrustedBlock`.
8. proptest: arbitrary blocks/sectors/digests never panic; fuzz target on the block parser.

## Validation status

NOT_RUN. Nothing compiled or executed. No real `espsecure`-signed image has been verified.
