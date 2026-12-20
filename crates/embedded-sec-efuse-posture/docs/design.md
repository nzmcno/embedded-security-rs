# Design

Full specification: `../../../specifications/efuse-posture.md`.

## Problem

Turn the six ESP32-S3 eFuse BLOCK0 read-register words, supplied by the caller, into a
typed security posture and a list of severity-ranked findings with stable codes, without
heap, `unsafe` or panics, on a device or a host.

## Non-goals

Reading or programming eFuses; BLOCK1..10 (MAC, calibration, user data, key material);
chips other than ESP32-S3; any guidance on circumventing eFuse protections.

## Evidence of gap (links, date checked)

2026-12-19: esp-hal 1.3.0 `efuse` (on-chip volatile reads, `#[instability::unstable]`,
`flash_encryption()` bool only, MSRV 1.100); espflash 4.7.0 (serial, `std`, MSRV 1.95,
`SecurityInfo` display from the ROM command, no findings); crates.io searches `efuse`,
`esp32 efuse`, `esp-efuse`, `espefuse`, `efuse parser` found nothing else relevant
(negative search ≠ proof of absence). Decision: CREATE.

## Public API

- `Block0` (`from_words`, `from_le_bytes`, `words`, `to_le_bytes`, `get`, `flag`, `field`,
  `with_field`, `ZERO`), `BLOCK0_WORDS`, `BLOCK0_BYTES`.
- Table: `Field`, `FieldDef`, `ESP32S3_BLOCK0_FIELDS`, `WrDisBit`, `KEY_BLOCKS`,
  `DIGEST_SLOTS`, `FIRST_KEY_EFUSE_BLOCK`, `RD_DIS_BLOCK_SYS_DATA2`.
- `Chip`, `Error`, `decode`, `decode_le_bytes`.
- `Posture` accessors; `FlashEncryption`, `JtagState`, `DownloadMode`, `KeyBlock`,
  `KeyPurpose`.
- `assess`, `Finding`, `FindingCode`, `Severity`, `Subject`, `Findings`, `MAX_FINDINGS`,
  `Report`.

## Input/output formats

Word order: `EFUSE_RD_WR_DIS_REG`, `EFUSE_RD_REPEAT_DATA0..4_REG` (TRM v1.8 §5.3.3,
Table 5.3-4; ESP-IDF `range_read_addr_blocks`). CSV `bit_start` n → word n/32, bit n%32.
Byte form: 24 bytes, words little-endian, word 0 first. Output: typed accessors, findings,
`Display`.

## Invariants

- `decode(Chip::Esp32S3, _)` is total; `Posture` stores only the chip and the words, and
  every accessor is a pure function of them (no inconsistent cached state).
- Table rows never overlap, lie inside 192 bits and have width 1..=32 (unit tests).
- Each `Field` variant has exactly one row (exhaustive-match unit test).
- Finding emission order is fixed; severity is a function of the code.

## Resource limits (estimates)

`Block0` 24 B; `Posture` 28 B; `Findings` ≈ 40 × 3 B + 2 × usize; worst case 33 findings
(capacity 40, overflow counted in `dropped()`, never expected). `Field::esp32s3_def` is a
linear scan over 29 rows.

## Error model

`Error::UnsupportedChip(Chip)` (checked first) and `Error::InvalidLength { expected,
actual }`. `Copy`, `Display`, `core::error::Error`, `#[non_exhaustive]`.

## Dependencies and features

None at runtime. `alloc`/`std` features exist for template parity only. Dev: proptest.
Fuzz: libfuzzer-sys (separate package, empty `[workspace]`).

## Threat model

Inputs may be adversarial: extraction is bounds-checked (`get`), loops are bounded, no
arithmetic can overflow (all shifts < 32). A forged dump can claim any posture; the crate
does not authenticate its input. BLOCK0 holds no secrets, so derived `Debug` is used.
Findings contain risk statements and source citations only.

## Design decisions

- **Computed accessors** instead of a decoded struct: no duplication of state; cost is a
  few shifts per call.
- **Table + `Field` enum**: rows are data (auditable against the CSV); lookups are by
  identifier, never by index, so no indexing can panic.
- **ESP-IDF semantics where documented**: release-mode rules, "complete" soft JTAG
  disable, first-match digest lookup and skipping revoked slots mirror
  `esp_*_cfg_verify_release_mode` and `esp_efuse_find_purpose` (facts only; no code).
- **Flash encryption mode** mirrors `esp_get_flash_encryption_mode` for ESP32-S3:
  release ⇔ enabled ∧ counter locked (`WR_DIS` bit 4 or `0b111`) ∧
  `DIS_DOWNLOAD_MANUAL_ENCRYPT` ∧ `DIS_DOWNLOAD_ICACHE` ∧ `DIS_DOWNLOAD_DCACHE`
  (the two cache bits apply because `SOC_EFUSE_DIS_DOWNLOAD_ICACHE/DCACHE` = 1).

## Open questions

- Does `DIS_USB_SERIAL_JTAG` alone make USB JTAG unavailable? Treated as "no"
  (conservative) pending hardware confirmation.
- Does an odd `SOFT_DIS_JTAG` disable USB JTAG as well as pad JTAG? Assumed "yes"
  (ESP-IDF release checks imply it); verify on hardware.
- Other chips (C3/C6/H2 share a similar 6-word BLOCK0 but different fields) could be added
  as further tables behind the same `Chip` switch.
