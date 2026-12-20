# Design

See `../../../specifications/firmware-verification-adapter.md` (authoritative).

## Problem
Offline, heap-free inventory of the RSA Secure Boot v2 signature sector of a supplied
ESP32-S3 image or authorised flash dump.

## Non-goals
Signature verification, signing, key handling, eFuse access, ECDSA/v1 blocks, image
header parsing, flash encryption.

## Evidence of gap (links, date checked 2026-12-19)
- Layout: https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/security/secure-boot-v2.html ; ESP-IDF `components/esp_rom/esp32s3/include/esp32s3/rom/secure_boot.h`, `rsa_pss.h`, `components/esp_image_verify/src/secure_boot_v2/secure_boot_signatures_bootloader.c` (ESP-IDF master; at tag v6.1.1 the same file is `components/bootloader_support/src/secure_boot_v2/secure_boot_signatures_bootloader.c`)`, `components/esp_rom/include/esp_rom_crc.h` (all Apache-2.0).
- espsign 0.1.0 https://crates.io/crates/espsign — verifier/signer, alloc + async, first slot only, can panic on a small buffer.
- rsa 0.10.0 (alloc, MSRV 1.87), p256 0.14 / ecdsa 0.17 (ECDSA only), ed25519-dalek 3.0 (not used by Espressif).
- crates.io searches "secure boot", "esp32 signature", "espsecure", "esp32 secure boot": no heap-free multi-slot inspector found (absence not proven).

## Public API
`SignatureBlock::{parse, version, reserved_is_zero, padding_is_zero, image_digest,
image_digest_matches, rsa_modulus, rsa_exponent, rsa_r_inverse, rsa_m_prime, signature,
stored_crc, key_material, as_bytes, key_digest (sha2)}`; `SignatureSector::{parse, slot,
slots, valid_blocks, valid_count, trailing_padding_is_erased, find_key_digest (sha2)}`;
`Slot` (`#[non_exhaustive]` since followup-03); `crc32_iso_hdlc`; constants; `Error`.

## Invariants
- A `SignatureBlock` exists only for length ≥ 1216, magic 0xE7, version 0x02, CRC match.
- Field references are produced by `split_first_chunk` at parse time; no accessor can panic.
- A slot is `Erased` iff all its 1216 bytes are 0xFF; slots are independent (ESP-IDF validates each block separately).
- Check order: length → magic → version → CRC (an ECDSA block reports `UnsupportedVersion`, not a CRC error).

## Resource limits (estimates)
See README.

## Error model
`Error::{Truncated{needed, available}, BadMagic(u8), UnsupportedVersion(u8), CrcMismatch{stored, computed}}`, `Copy + Eq + Hash + Display + core::error::Error`, `#[non_exhaustive]`.

## Dependencies and features
`sha2` 0.10 optional (sha2 0.10.9: edition 2018, README MSRV 1.41; 0.11 deliberately not used because it needs Rust 1.85).

## Threat model
Untrusted image bytes. CRC is not authentication. Consumers must never present `Valid` as
"signed"; documentation and type docs repeat this. No secret material is handled (public key
and signature are public).

## Open questions
- Confirm against a real `espsecure`/`espsign`-signed image in the validation phase (synthetic fixtures only so far).
- Whether to add an ECDSA v2 layout parser for other Espressif chips (needs the ECDSA block struct from ESP-IDF headers).
- A `verify` adapter wrapping `espsign` behind an `alloc` feature (deferred; see spec).
