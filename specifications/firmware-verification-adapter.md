# Specification: firmware-verification-adapter → embedded-sec-secure-boot-block

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE `embedded-sec-secure-boot-block` (read-only metadata parser). Signature verification itself: WRAP deferred / HARDWARE_REQUIRED (see below) |
| Target | PORTABLE_NO_STD (parses bytes; names no ESP type) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-23 |
| Date checked | 2026-12-19 |

## Problem

An assessment tool examining a supplied ESP32-S3 firmware image (or a flash dump the
operator is authorised to read) wants to answer, offline and without keys:
*Is a Secure Boot v2 signature sector present? How many well-formed signature blocks
does it hold? Which public-key digest does each block carry (to compare with the
device's eFuse key digests)? Which image digest does each block claim?* Signature
verification is the second, separate step.

## Non-goals

- No new cryptography. RSA-PSS verification is **not** implemented here.
- No signing, no key generation, no eFuse programming, no bypass/downgrade logic.
- No ECDSA Secure Boot v2 block layout (version `0x03`, used on other Espressif chips);
  such blocks are reported as `UnsupportedVersion(3)`.
- No Secure Boot v1, no flash-encryption handling, no ESP image header parsing
  (that is the P0 `firmware-metadata` ticket).

## Evidence

### Signature block layout (verified from Espressif public sources, 2026-12-19)

- ESP-IDF Secure Boot v2 guide for ESP32-S3:
  <https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/secure-boot-v2.html>
  ("Signature Block Format" section).
- ESP-IDF ROM header `components/esp_rom/esp32s3/include/esp32s3/rom/secure_boot.h`
  (Apache-2.0): `CRC_SIGN_BLOCK_LEN 1196`, `SIG_BLOCK_PADDING 4096`,
  `ETS_SECURE_BOOT_V2_SIGNATURE_MAGIC 0xE7`, `SECURE_BOOT_NUM_BLOCKS 3`,
  `struct ets_secure_boot_sig_block { magic_byte; version; _reserved1; _reserved2; image_digest[32]; ets_rsa_pubkey_t key; signature[384]; block_crc (uint32); _padding[16] }`,
  and `struct ets_secure_boot_signature { block[3]; _padding[4096 - 3*sizeof(block)] }`.
- `components/esp_rom/esp32s3/include/esp32s3/rom/rsa_pss.h`:
  `ets_rsa_pubkey_t { uint8_t n[384]; uint32_t e; uint8_t rinv[384]; uint32_t mdash; }` (776 bytes).
- `components/esp_image_verify/src/secure_boot_v2/secure_boot_signatures_bootloader.c` (ESP-IDF master; at tag v6.1.1 the same file is `components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_bootloader.c`)`:
  a block is valid iff `magic_byte == 0xE7` and
  `block_crc == esp_rom_crc32_le(0, block, CRC_SIGN_BLOCK_LEN)`; blocks are checked
  independently (the loop does not stop at the first invalid block); the key digest is
  SHA-256 over `block.key` (the 776-byte `ets_rsa_pubkey_t`).
- `components/esp_rom/include/esp_rom_crc.h`: CRC32 polynomial `0x04c11db7`; helpers
  invert the register before and after each call, so `esp_rom_crc32_le(0, …)` equals
  CRC-32 with init `0xFFFFFFFF`, reflected input/output, xorout `0xFFFFFFFF`
  (CRC-32/ISO-HDLC, "zlib" CRC; check value for `"123456789"` = `0xCBF43926`,
  per the CRC RevEng catalogue <https://reveng.sourceforge.io/crc-catalogue/17plus.htm#crc.cat.crc-32-iso-hdlc>).
- `esp_secure_boot.h`: scheme numbers `ESP_SECURE_BOOT_V2_RSA = 2`, `ESP_SECURE_BOOT_V2_ECDSA = 3`.
- Byte order: the struct is stored in the chip's native little-endian order, so
  `e`, `mdash` and `block_crc` are little-endian `u32`. The `n`, `rinv` and signature
  byte arrays are exposed raw (their internal word order is consumed by the ROM and not
  interpreted by this crate).

Resulting offsets (bytes): magic 0, version 1, reserved 2..4, image digest 4..36,
modulus 36..420, exponent 420..424, R⁻¹ 424..808, M′ 808..812, signature 812..1196,
CRC 1196..1200, padding 1200..1216. Key-digest input = 36..812 (776 bytes). Three
blocks are contiguous at sector offsets 0, 1216, 2432; the sector is 4096 bytes and the
rest is padding (erased `0xFF` when unused, per the guide).

### Verification crates (for the deferred WRAP)

| Crate | Version | License | no_std | Finding |
|---|---|---|---|---|
| [rsa](https://crates.io/crates/rsa) | 0.10.0 | MIT OR Apache-2.0 | `#![no_std]` but `extern crate alloc` unconditional; `rust-version = "1.87"` | Has `pss::VerifyingKey::new_with_salt_len` (salt 32 needed). Requires a heap and a big-integer key built from the ROM-format modulus (word order must be verified). |
| [p256](https://crates.io/crates/p256) / [ecdsa](https://crates.io/crates/ecdsa) | 0.14.0 / 0.17.1 | Apache-2.0 OR MIT | `#![no_std]` | Only relevant to ECDSA Secure Boot (not ESP32-S3). |
| [ed25519-dalek](https://crates.io/crates/ed25519-dalek) | 3.0.0 | BSD-3-Clause | `#![no_std]` | Not used by Espressif Secure Boot. |
| [esp-hal](https://crates.io/crates/esp-hal) | 1.3.0 | MIT OR Apache-2.0 | yes | `rsa` and `sha` driver modules exist but are in the `unstable_module!` set. |
| ROM | — | — | — | The chip ROM already performs `ets_rsa_pss_verify` at boot. |
| [espsign](https://crates.io/crates/espsign) ([repo](https://github.com/ivmarkov/espsign)) | 0.1.0 (2025-01-10) | MIT OR Apache-2.0 | lib is `#![no_std]` but needs `alloc` (uses `rsa` 0.9, `num-bigint`, `sha2` 0.10, `crc` 3.2, async `embedded-io-async` 0.6, `log`, `rand_core`); default features `bin`/`std` | **Existing Secure Boot v2 RSA signer/verifier.** `SBV2RsaSignatureBlock::{load, verify, verify_image_hash, load_and_verify, sign}`. Loads a single block (first slot) through async I/O; `load_and_verify` panics if the buffer is ≤ 4096 bytes. Independently confirms the layout, CRC-32/ISO-HDLC stored little-endian, and that the PSS signature is stored little-endian. |

## Decision

1. **CREATE `embedded-sec-secure-boot-block`**: small, portable, dependency-free,
   read-only parser for the documented RSA Secure Boot v2 signature block and sector,
   including CRC validation (non-cryptographic integrity check from the public spec),
   plus an optional `sha2` feature (RustCrypto) computing the eFuse key digest.
   crates.io searches on 2026-12-19 ("secure boot", "esp32 signature", "espsecure",
   "esp32 secure boot") found `espsign` (see table; heap + async + single slot) and no
   heap-free multi-slot inspector (absence not proven).
   Espressif's own tooling (`espsecure`) is Python and GPL-licensed esptool; nothing was
   copied from it — the layout comes from the Apache-2.0 ESP-IDF headers and docs.
2. **RSA-PSS verification: REUSE/WRAP `espsign` (deferred).** `espsign` 0.1.0 already
   verifies Secure Boot v2 RSA blocks with RustCrypto (`rsa` 0.9, `alloc`). A future
   adapter would call it with `default-features = false` behind an `alloc`-gated
   feature, after (a) checking its MSRV/feature set builds for the target and (b)
   validating against a known-good signed image. On-device boot verification is done
   by the ROM; an `esp-hal::rsa` accelerated path is HARDWARE_REQUIRED. Not authored now.

   Why the parser is still a gap next to `espsign`: `espsign` needs a heap and async
   I/O, inspects only the first of the three slots, does not report erased vs corrupted
   slots, and can panic on a small buffer. `embedded-sec-secure-boot-block` is a
   synchronous, heap-free, dependency-free, panic-free **inventory** view over all three
   slots, suitable for constrained offline assessment; it performs no verification.

## Public API

```rust,ignore
pub const BLOCK_LEN: usize = 1216;
pub const CRC_COVERED_LEN: usize = 1196;
pub const SECTOR_LEN: usize = 4096;
pub const MAX_BLOCKS: usize = 3;
pub const MAGIC: u8 = 0xE7;
pub const VERSION_RSA: u8 = 0x02;
pub const KEY_MATERIAL_LEN: usize = 776;
pub const SIGNATURE_AREA_LEN: usize = MAX_BLOCKS * BLOCK_LEN; // 3648

pub fn crc32_iso_hdlc(data: &[u8]) -> u32;

pub struct SignatureBlock<'a>;                      // Copy, borrowed view
impl<'a> SignatureBlock<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error>;  // first 1216 bytes
    pub fn version(&self) -> u8;
    pub fn reserved_is_zero(&self) -> bool;
    pub fn padding_is_zero(&self) -> bool;
    pub fn image_digest(&self) -> &'a [u8; 32];
    pub fn image_digest_matches(&self, computed: &[u8; 32]) -> bool;
    pub fn rsa_modulus(&self) -> &'a [u8; 384];
    pub fn rsa_exponent(&self) -> u32;               // little-endian
    pub fn rsa_r_inverse(&self) -> &'a [u8; 384];
    pub fn rsa_m_prime(&self) -> u32;                // little-endian
    pub fn signature(&self) -> &'a [u8; 384];
    pub fn stored_crc(&self) -> u32;
    pub fn key_material(&self) -> &'a [u8; 776];
    pub fn as_bytes(&self) -> &'a [u8; 1216];
    #[cfg(feature = "sha2")] pub fn key_digest(&self) -> [u8; 32];
}

pub enum Slot<'a> { Valid(SignatureBlock<'a>), Erased, Invalid(Error) }
pub struct SignatureSector<'a>;
impl<'a> SignatureSector<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error>; // needs >= 3648 bytes
    pub fn slot(&self, index: usize) -> Option<Slot<'a>>;
    pub fn slots(&self) -> [Slot<'a>; 3];
    pub fn valid_blocks(&self) -> impl Iterator<Item = SignatureBlock<'a>>;
    pub fn valid_count(&self) -> usize;
    pub fn trailing_padding_is_erased(&self) -> Option<bool>; // None if < 4096 bytes supplied
    #[cfg(feature = "sha2")] pub fn find_key_digest(&self, efuse_digest: &[u8; 32]) -> Option<usize>;
}

#[non_exhaustive]
pub enum Error { Truncated { needed: usize, available: usize }, BadMagic(u8),
                 UnsupportedVersion(u8), CrcMismatch { stored: u32, computed: u32 } }
```

`Debug` of `SignatureBlock` prints version, CRC and a digest prefix only (key and
signature are public data, but printing 1216 bytes is not useful).

## Invariants

- Parsing never panics, never allocates, reads at most `SIGNATURE_AREA_LEN`/`SECTOR_LEN` bytes.
- A `SignatureBlock` exists only if magic, version (`0x02`) and CRC are correct.
- A slot is `Erased` iff all 1216 bytes are `0xFF`; otherwise `Valid` or `Invalid(e)`.
- Reserved/padding non-zero bytes do not invalidate (the ROM check ignores them) but are
  observable via `reserved_is_zero` / `padding_is_zero`.
- **A valid block is not a verified signature.** Documentation states this prominently.

## Resource limits

`SignatureBlock` is one reference (pointer-sized). `SignatureSector` is one slice
reference. CRC is a bitwise loop: 8 iterations per byte, 1196 bytes per block (no table,
to save 1 KiB of flash). No recursion.

## Error model

`Error` is `Debug + Clone + Copy + PartialEq + Eq + Hash`, `Display`, `core::error::Error`, `#[non_exhaustive]`.

## Dependencies / features

| Feature | Effect |
|---|---|
| (none) | zero dependencies |
| `sha2` | `sha2 = { version = "0.10", default-features = false }` (MIT OR Apache-2.0, MSRV 1.72) for `key_digest` |
| `alloc`, `std` | reserved for parity with the template; no API change |

## Licensing rationale

Independently authored from Apache-2.0 headers and public documentation (facts:
offsets, constants); no code copied. GPL `esptool/espsecure` not consulted.

## Threat model

Input is an untrusted image. Attacks considered: truncated sectors, forged CRC,
oversized/garbage blocks, all-`0xFF` sectors. A forger can always produce a block with a
correct CRC — consumers must not treat `Valid` as authentic. Key-digest comparison with
eFuse values tells which *key* a block claims, not that the signature is genuine.

## Synthetic examples / acceptance cases

1. CRC KAT: `crc32_iso_hdlc(b"123456789") == 0xCBF43926`; `crc32_iso_hdlc(b"") == 0`.
2. Synthetic block (pattern-filled fields, CRC computed) parses; each accessor returns the field at the documented offset.
3. Flip any byte in 0..1196 → `CrcMismatch` (or `BadMagic`/`UnsupportedVersion` for bytes 0/1).
4. Magic `0xE8` → `BadMagic(0xE8)`; version `3` with correct CRC → `UnsupportedVersion(3)`.
5. 1215 bytes → `Truncated { needed: 1216, available: 1215 }`.
6. Sector with blocks [valid, erased, corrupted] → slots `[Valid, Erased, Invalid(CrcMismatch)]`, `valid_count() == 1`.
7. Non-zero reserved byte with correct CRC → still valid, `reserved_is_zero() == false`.
8. Property: `parse` and `SignatureSector::parse` never panic on arbitrary bytes (proptest + fuzz).

## Validation status

NOT_RUN.
