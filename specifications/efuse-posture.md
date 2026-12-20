# Specification: efuse-posture → embedded-sec-efuse-posture

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE `embedded-sec-efuse-posture` |
| Target | PORTABLE_NO_STD (interprets supplied words; names no HAL/PAC type) |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-25 |
| Date checked | 2026-12-19 |

## Problem

An authorised assessor (or a device's own self-test) has the ESP32-S3 eFuse **BLOCK0**
read registers in hand — the system/security parameter block — and wants a typed answer to
"what is this chip's security posture?": is flash encryption on, and in development or
release mode; is Secure Boot v2 on, with which digest slots active or revoked; are pad
JTAG / USB JTAG disabled (hard or soft); is ROM download mode disabled, restricted to
secure download mode, or open; are the key blocks that hold secrets read- and
write-protected. The answer must be deterministic, cite its sources, never panic on any
input and run without heap on the device or on a host.

## Non-goals

- No eFuse **reading** from hardware (no register access, no `unsafe`): the caller
  supplies the words. A HAL adapter can be layered on top later.
- No eFuse **programming**, no burn recommendations as commands, and no guidance on
  bypassing, reversing or attacking eFuse protections. Findings describe observed
  configuration and its risk only (standards/security.md).
- No decoding of BLOCK1..BLOCK10 (MAC, calibration, user data, key material). Key
  material is never an input.
- Only ESP32-S3 is implemented. Other chips are accepted in the `Chip` enum and return
  `Error::UnsupportedChip`.
- Fields not needed for security posture (flash/PSRAM pad config, VDD_SPI, watchdog,
  UART print control, flash ECC, wafer/package versions) are out of scope.

## Evidence of gap

Searched 2026-12-19 (negative search results are not proof of absence).

| Candidate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| esp-hal `efuse` module | 1.3.0 (2026-12-08) | https://crates.io/crates/esp-hal , source `src/efuse/` | Reads eFuse fields from the live chip via volatile register reads; generated per-chip field constants; `flash_encryption()` bool | Hardware-bound (`cfg(esp32s3)`, `unsafe` reads) — not usable on a host or on supplied data; `#[instability::unstable]`; no posture model, no development/release distinction, no JTAG/download/key-protection findings; MSRV 1.100 | MIT OR Apache-2.0 |
| espflash | 4.7.0 (2026-10-29) | https://crates.io/crates/espflash , source `src/target/efuse/`, `src/connection/mod.rs` | Host flasher; per-chip eFuse field tables; `SecurityInfo` display from the ROM `get-security-info` command (secure boot on/off, revoked keys, crypt count, JTAG, cache) | `std`, serial-port bound, edition 2024 / MSRV 1.95; no BLOCK0-word input API; no findings, no release-mode or key read/write-protection analysis | MIT OR Apache-2.0 |
| esptools | 0.1.2 | https://crates.io/crates/esptools | Bundles the esptool/espefuse executables | Not a library; wraps GPL-2.0 tools (not consulted) | — |
| efuse | 0.1.0 (2019) | https://crates.io/crates/efuse | "Software fuses" | Unrelated | — |

crates.io queries used: `efuse`, `esp32 efuse`, `esp-efuse`, `espefuse`, `efuse parser`
(`https://crates.io/api/v1/crates?q=...`). esp-hal 1.3.0 source was read from the
downloaded crate; its S3 field constants (e.g. `SPI_BOOT_CRYPT_CNT = (block 0, word 2,
bit 82, width 3)`) agree with the word mapping chosen here (independent corroboration
only; no code taken).

Decision: **CREATE**. EXTEND of esp-hal is not suitable: the posture/findings layer is
policy over supplied data and must be host-usable and HAL-independent; esp-hal's module
is a hardware accessor. A future `esp-hal` adapter can feed `Block0::from_words`.

## Sources (facts cited; nothing copied)

- ESP-IDF **v6.1.1** (tag object `28569fea03f8059256af6cf37d2651b030382c06`, commit
  `051e4c4eb20346e043cdd47bc388fde75ff8af63`, released 2026-11-16), Apache-2.0:
  - `components/efuse/esp32s3/esp_efuse_table.csv` (raw file SHA-256
    `cdbede45a9fa5f21d0948723e27b07f493e437bae3e35ff40148f00b46c248a6`;
    header: generated from efuses.yaml version `7127dd097e72bb90d0b790d460993126`) —
    https://raw.githubusercontent.com/espressif/esp-idf/v6.1.1/components/efuse/esp32s3/esp_efuse_table.csv
  - `components/efuse/esp32s3/include/esp_efuse_chip.h` (`esp_efuse_purpose_t` 0..11).
  - `components/efuse/esp32s3/esp_efuse_utility.c` (`range_read_addr_blocks`: BLOCK0 =
    `EFUSE_RD_WR_DIS_REG` .. `EFUSE_RD_REPEAT_DATA4_REG`).
  - `components/soc/esp32s3/register/soc/efuse_reg.h` (register offsets 0x2C..0x40 and
    `_S` shift values used to cross-check every row).
  - `components/soc/esp32s3/include/soc/soc_caps.h` (`SOC_EFUSE_BLOCK9_KEY_PURPOSE_QUIRK`,
    `SOC_EFUSE_SECURE_BOOT_KEY_DIGESTS 3`, `SOC_EFUSE_SOFT_DIS_JTAG`).
  - `components/bootloader_support/src/flash_encrypt.c`
    (`esp_flash_encryption_cfg_verify_release_mode`) and
    `components/bootloader_support/src/secure_boot.c`
    (`esp_secure_boot_cfg_verify_release_mode`).
  - `components/efuse/src/efuse_controller/keys/with_key_purposes/esp_efuse_api_key.c`
    (`esp_efuse_write_key`: read-protects XTS/HMAC purposes, write-protects key and
    purpose; refuses XTS purposes in BLOCK9).
  - `components/efuse/src/esp_efuse_fields.c` (`esp_efuse_read_secure_version` =
    popcount; flash encryption enabled = odd parity of SPI_BOOT_CRYPT_CNT).
- ESP-IDF v6.1.1 ESP32-S3 documentation:
  - Flash Encryption — https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/security/flash-encryption.html
    ("Relevant eFuses", "Flash Encryption Process", "Development Mode", "Release Mode",
    "Best Practices").
  - Secure Boot v2 — https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/security/secure-boot-v2.html
    ("eFuse Usage", "Restrictions After Secure Boot Is Enabled", "Key Management",
    "Key Revocation", "Aggressive Approach").
  - Security Overview — https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/security/security.html
    ("JTAG", "UART Download Mode").
  - eFuse Manager — https://docs.espressif.com/projects/esp-idf/en/v6.1.1/esp32s3/api-reference/system/efuse.html
    (block list; BLOCK9 flash-encryption erratum note).
- ESP32-S3 Technical Reference Manual **v1.8**,
  https://www.espressif.com/sites/default/files/documentation/esp32-s3_technical_reference_manual_en.pdf :
  Chapter 5 eFuse Controller — Table 5.3-1 (BLOCK0 parameters and WR_DIS bit numbers),
  Table 5.3-2 (key purpose values), Table 5.3-3 (WR_DIS/RD_DIS bits of BLOCK4..10),
  §5.3.1.1 EFUSE_WR_DIS, §5.3.1.2 EFUSE_RD_DIS, §5.3.3 Table 5.3-4 (read registers);
  register summary (`EFUSE_RD_WR_DIS_REG` 0x2C = BLOCK0 data register 0 …
  `EFUSE_RD_REPEAT_DATA4_REG` 0x40 = data register 5); Chapter 8 Chip Boot Control
  (EFUSE_DIS_DOWNLOAD_MODE, EFUSE_ENABLE_SECURITY_DOWNLOAD, EFUSE_DIS_DIRECT_BOOT;
  Table 8.5-1 JTAG signal source control); §21.2.2 Downstream JTAG Enable Mode (odd
  SOFT_DIS_JTAG count disables JTAG; HMAC re-enable).
- **Not consulted**: esptool / espefuse / espsecure source (GPL-2.0).

## Public API (sketch)

```rust,ignore
pub enum Chip { Esp32, Esp32S2, Esp32S3, Esp32C2, Esp32C3, Esp32C5, Esp32C6, Esp32H2, Esp32P4 } // non_exhaustive
pub const BLOCK0_WORDS: usize = 6; pub const BLOCK0_BYTES: usize = 24;
pub struct Block0;                       // from_words([u32; 6]), from_le_bytes(&[u8]) -> Result, words(), to_le_bytes(), get(Field), with_field(Field, u32)
pub enum Field { WrDis, RdDis, ..., SecureVersion, DisUsbOtgDownloadMode }       // non_exhaustive
pub struct FieldDef { field, name, word, bit, width }                           // bit_start()
pub const ESP32S3_BLOCK0_FIELDS: &[FieldDef];                                    // table, every row cited
pub enum WrDisBit { RdDis = 0, DisableFlagsGroup = 2, SpiBootCryptCnt = 4, ..., SoftDisJtag = 31 }
pub enum KeyPurpose { User, Reserved, XtsAes256Key1, ..., SecureBootDigest2, Unknown(u8) }
pub fn decode(chip: Chip, block0: &Block0) -> Result<Posture, Error>;
pub fn decode_le_bytes(chip: Chip, bytes: &[u8]) -> Result<Posture, Error>;
impl Posture { flash_encryption(), secure_boot_enabled(), pad_jtag(), usb_jtag(), download_mode(), keys(), ..., findings(), report() }
pub fn assess(posture: &Posture) -> Findings;
pub struct Finding { code: FindingCode, subject: Subject };  pub enum Severity { Info, Low, Medium, High, Critical }
impl Display for Posture / Finding / Findings / Report
```

## Input/output formats

- **Word order** (normative for this crate): index 0 = `EFUSE_RD_WR_DIS_REG` (offset
  0x2C), index 1..=5 = `EFUSE_RD_REPEAT_DATA0_REG` .. `EFUSE_RD_REPEAT_DATA4_REG`
  (0x30..0x40) — TRM v1.8 Table 5.3-4 and register summary; identical to ESP-IDF
  `range_read_addr_blocks[EFUSE_BLK0]`.
- CSV `bit_start` `n` (0..191) maps to word `n / 32`, bit `n % 32` (bit 0 = LSB).
  Cross-checked against `efuse_reg.h` `_S` values (e.g. SPI_BOOT_CRYPT_CNT 82 → word 2
  bit 18 = `EFUSE_SPI_BOOT_CRYPT_CNT_S 18` in `EFUSE_RD_REPEAT_DATA1_REG`).
- **Byte form**: exactly 24 bytes = the six words in the order above, each
  little-endian (`u32::from_le_bytes`). Other lengths → `Error::InvalidLength`.
- Output: `Posture` (typed accessors), `Findings` (fixed capacity 40), `Display`
  compact report.

### Field table (ESP32-S3, CSV v6.1.1; word/bit derived as above)

| Field | CSV bit_start | width | word | bit |
|---|---|---|---|---|
| WR_DIS | 0 | 32 | 0 | 0 |
| RD_DIS | 32 | 7 | 1 | 0 |
| DIS_DOWNLOAD_ICACHE | 42 | 1 | 1 | 10 |
| DIS_DOWNLOAD_DCACHE | 43 | 1 | 1 | 11 |
| DIS_FORCE_DOWNLOAD | 44 | 1 | 1 | 12 |
| SOFT_DIS_JTAG | 48 | 3 | 1 | 16 |
| DIS_PAD_JTAG (alias HARD_DIS_JTAG) | 51 | 1 | 1 | 19 |
| DIS_DOWNLOAD_MANUAL_ENCRYPT | 52 | 1 | 1 | 20 |
| SPI_BOOT_CRYPT_CNT | 82 | 3 | 2 | 18 |
| SECURE_BOOT_KEY_REVOKE0/1/2 | 85/86/87 | 1 | 2 | 21/22/23 |
| KEY_PURPOSE_0/1 | 88/92 | 4 | 2 | 24/28 |
| KEY_PURPOSE_2/3/4/5 | 96/100/104/108 | 4 | 3 | 0/4/8/12 |
| SECURE_BOOT_EN | 116 | 1 | 3 | 20 |
| SECURE_BOOT_AGGRESSIVE_REVOKE | 117 | 1 | 3 | 21 |
| DIS_USB_JTAG | 118 | 1 | 3 | 22 |
| DIS_USB_SERIAL_JTAG (alias DIS_USB_DEVICE) | 119 | 1 | 3 | 23 |
| STRAP_JTAG_SEL | 120 | 1 | 3 | 24 |
| DIS_DOWNLOAD_MODE | 128 | 1 | 4 | 0 |
| DIS_DIRECT_BOOT (alias DIS_LEGACY_SPI_BOOT) | 129 | 1 | 4 | 1 |
| DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE (alias DIS_USB_DOWNLOAD_MODE) | 132 | 1 | 4 | 4 |
| ENABLE_SECURITY_DOWNLOAD | 133 | 1 | 4 | 5 |
| SECURE_VERSION | 142 | 16 | 4 | 14 |
| DIS_USB_OTG_DOWNLOAD_MODE | 159 | 1 | 4 | 31 |

No security field in this subset straddles a word; the extractor nevertheless handles
straddling ranges (unit-tested). Word 5 (`EFUSE_RD_REPEAT_DATA4_REG`) holds only
wafer/block-version check disables (out of scope) and is carried but not interpreted.

### WR_DIS / RD_DIS mapping (CSV `WR_DIS.*` / `RD_DIS.*` rows; TRM Tables 5.3-1, 5.3-3)

- WR_DIS bit 0: RD_DIS · bit 2: DIS_ICACHE, DIS_DCACHE, DIS_DOWNLOAD_ICACHE/DCACHE,
  DIS_FORCE_DOWNLOAD, DIS_USB_OTG, DIS_TWAI, DIS_APP_CPU, DIS_PAD_JTAG,
  DIS_DOWNLOAD_MANUAL_ENCRYPT, DIS_USB_JTAG, DIS_USB_SERIAL_JTAG, STRAP_JTAG_SEL,
  USB_PHY_SEL · bit 4: SPI_BOOT_CRYPT_CNT · bits 5/6/7: SECURE_BOOT_KEY_REVOKE0/1/2 ·
  bits 8..13: KEY_PURPOSE_0..5 · bit 15: SECURE_BOOT_EN · bit 16:
  SECURE_BOOT_AGGRESSIVE_REVOKE · bit 18: DIS_DOWNLOAD_MODE, DIS_DIRECT_BOOT,
  DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE, ENABLE_SECURITY_DOWNLOAD, SECURE_VERSION (and other
  boot config) · bit 19: DIS_USB_OTG_DOWNLOAD_MODE · bits 23..28: BLOCK_KEY0..5 · bit 31:
  SOFT_DIS_JTAG.
- RD_DIS bit n (n = 0..5) read-protects BLOCK_KEYn (= eFuse BLOCK4+n); bit 6 protects
  BLOCK_SYS_DATA2 (BLOCK10).

### Key purposes (esp_efuse_chip.h; TRM Table 5.3-2)

0 USER · 1 RESERVED · 2 XTS_AES_256_KEY_1 · 3 XTS_AES_256_KEY_2 · 4 XTS_AES_128_KEY ·
5 HMAC_DOWN_ALL · 6 HMAC_DOWN_JTAG · 7 HMAC_DOWN_DIGITAL_SIGNATURE · 8 HMAC_UP ·
9/10/11 SECURE_BOOT_DIGEST0/1/2 · 12..15 → `Unknown(n)`.

## Derived posture (precise definitions)

- Flash encryption enabled ⇔ popcount(SPI_BOOT_CRYPT_CNT) is odd (values 1, 2, 4, 7 →
  enabled; 0, 3, 5, 6 → disabled).
- **Release mode** ⇔ enabled ∧ DIS_DOWNLOAD_MANUAL_ENCRYPT ∧ DIS_DOWNLOAD_ICACHE ∧
  DIS_DOWNLOAD_DCACHE ∧ (SPI_BOOT_CRYPT_CNT = 0b111 ∨ WR_DIS bit 4) — the two cache bits
  were added after independent review (reviewer-25): on ESP32-S3 the SoC capability flags
  for both download-cache eFuses are set, so ESP-IDF v6.1.1 `esp_get_flash_encryption_mode`
  requires them before reporting RELEASE. Otherwise enabled ⇒ **development mode** (flash-encryption guide
  "Flash Encryption Process": release mode additionally sets DIS_DOWNLOAD_MANUAL_ENCRYPT
  and write-protects SPI_BOOT_CRYPT_CNT; `esp_flash_encryption_cfg_verify_release_mode`
  accepts a counter at its maximum in place of the write protection).
- JTAG source per TRM Table 8.5-1. Pad JTAG: hard-disabled if DIS_PAD_JTAG; else
  soft-disabled if popcount(SOFT_DIS_JTAG) is odd; else enabled. USB JTAG: hard-disabled
  if DIS_USB_JTAG; else soft-disabled if odd; else enabled. (Assumption, documented:
  soft disable applies to both sources, consistent with ESP-IDF release checks that skip
  both hard-disable checks when soft disable is complete. DIS_USB_SERIAL_JTAG is reported
  but not counted as disabling USB JTAG.)
- Soft disable "complete" ⇔ popcount = 3 ∧ some key purpose is HMAC_DOWN_JTAG or
  HMAC_DOWN_ALL (`esp_*_cfg_verify_release_mode`).
- Download mode: DIS_DOWNLOAD_MODE ⇒ Disabled; else ENABLE_SECURITY_DOWNLOAD ⇒ Secure;
  else Enabled (TRM ch. 8; `esp_secure_boot_cfg_verify_release_mode`).
- Digest slot `s` (0..2) is present if some KEY_PURPOSE_n = SECURE_BOOT_DIGESTs (first
  match, like `esp_efuse_find_purpose`), active if present ∧ ¬SECURE_BOOT_KEY_REVOKEs.
- Secure version = popcount(SECURE_VERSION) (`esp_efuse_read_secure_version`; the
  application may configure fewer than 16 bits — the raw value is also exposed).

## Findings (stable codes)

| Code | Variant | Severity | Condition | Source |
|---|---|---|---|---|
| EFP-001 | FlashEncryptionDisabled | High | parity even | FE guide "Relevant eFuses" |
| EFP-002 | FlashEncryptionDevelopmentMode | High | enabled ∧ ¬release | FE guide "Flash Encryption Process", "Release Mode" |
| EFP-003 | SecureBootDisabled | High | ¬SECURE_BOOT_EN | SBv2 "eFuse Usage" |
| EFP-004 | SecureBootNoActiveDigest | High | SB on ∧ 0 active digests | `esp_secure_boot_cfg_verify_release_mode` |
| EFP-005 | PadJtagEnabled | High | pad JTAG enabled | TRM Table 8.5-1; Security "JTAG" |
| EFP-006 | UsbJtagEnabled | High | USB JTAG enabled | same |
| EFP-007 | JtagSoftDisableIncomplete | Medium | an interface relies on soft disable ∧ ¬complete | release-mode checks |
| EFP-008 | DownloadModeUnrestricted | High | download mode Enabled | Security "UART Download Mode"; TRM ch. 8 |
| EFP-009 | SecretKeyNotReadProtected | Critical | XTS/HMAC purpose ∧ RD_DIS bit clear | `esp_efuse_write_key`; FE release check |
| EFP-010 | KeyNotWriteProtected | Medium | security purpose ∧ WR_DIS 23+n clear | `esp_efuse_write_key`; SBv2 "eFuse Usage" |
| EFP-011 | KeyPurposeNotWriteProtected | Medium | security purpose ∧ WR_DIS 8+n clear | same |
| EFP-012 | ReadProtectionNotWriteProtected | Medium | SB on ∧ WR_DIS bit 0 clear | SBv2 "Restrictions After Secure Boot Is Enabled" |
| EFP-013 | DisableFlagsNotWriteProtected | Low | FE on ∧ WR_DIS bit 2 clear | FE release check (`WR_DIS_DIS_ICACHE`) |
| EFP-014 | DownloadCacheNotDisabled | Medium | FE on ∧ ¬(DIS_DOWNLOAD_ICACHE ∧ DCACHE) | FE guide "Flash Encryption Process" |
| EFP-015 | DirectBootNotDisabled | Medium | (FE ∨ SB on) ∧ ¬DIS_DIRECT_BOOT | both release checks |
| EFP-016 | UnusedDigestSlotNotRevoked | Low | SB on ∧ slot absent ∧ not revoked (per slot) | SBv2 "eFuse Usage", "Key Management" |
| EFP-017 | SecureBootDigestReadProtected | Medium | active digest block ∧ RD_DIS bit set | SBv2 "eFuse Usage" |
| EFP-018 | XtsKeyInBlockKey5 | Medium | XTS purpose in KEY5 | eFuse Manager (BLOCK9 erratum); soc_caps quirk |
| EFP-019 | XtsKeyConfigInconsistent | Medium | 256-bit half missing, or 128 mixed with 256 | FE guide "Relevant eFuses"; flash_encrypt.c comment |
| EFP-020 | UnrecognizedKeyPurpose | Low | purpose RESERVED or 12..15 | esp_efuse_chip.h; TRM Table 5.3-2 |
| EFP-021 | AggressiveRevokeDisabled | Info | SB on ∧ ¬AGGRESSIVE_REVOKE | SBv2 "Aggressive Approach" |

"Security purpose" = XTS*, HMAC*, or an active SECURE_BOOT_DIGEST*. Revoked digest slots
are skipped like ESP-IDF does. Worst-case finding count is 33 (11 device-level — EFP-005/006 and EFP-007 are mutually exclusive — + 3 digest-slot + 19 key-block; ≤ capacity 40).

## Invariants

- `decode(Chip::Esp32S3, _)` is total over all `[u32; 6]`; `from_le_bytes` is `Ok`
  iff the length is 24.
- No panics, no `unsafe`, no heap, no recursion; every loop bounded by ≤ 32 bits, 6 keys,
  3 slots or the 29-row table.
- Findings are emitted in a fixed order (by code, then key/slot index).

## Resource limits (estimates, not measurements)

`Block0` 24 B; `Posture` 28 B; `Finding` 3 B; `Findings` ≈ 40×3 + 2×usize ≈ 128–136 B;
`Report` ≈ `Findings` + one pointer. Stack for `assess` well under 1 KiB (estimate).

## Error model

`Error::{UnsupportedChip(Chip), InvalidLength { expected, actual }}`; `#[non_exhaustive]`,
`Copy`, `Display`, `core::error::Error`.

## Dependencies / features

Zero runtime dependencies. Features `alloc`, `std` (template parity, no API change).
Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4.

## Licensing rationale

Independently authored from Apache-2.0 ESP-IDF data and Espressif's public TRM/docs;
field facts (names, offsets, widths, enum values) are cited, not copied as code. GPL
esptool/espefuse not read. Package license MIT OR Apache-2.0.

## Threat model

Input is attacker-controllable (a forged or corrupted dump): decoding is total and
bounded. A forged dump can of course *claim* any posture — the crate reports what the
words say; provenance of the words (read on-device, attested) is the caller's concern.
BLOCK0 holds no key material or MAC address (those live in BLOCK1/BLOCK4..9), so derived
`Debug` is acceptable. Output contains no exploitation steps.

## Synthetic examples

All fixtures are hand-derived bit patterns (see `tests/common/mod.rs`): factory-fresh
(all zero), a hardened release configuration (zero findings), and a development-mode
configuration.

## Acceptance cases

- Field extraction at bit 0, bit 31, word boundaries (KEY_PURPOSE_1 ends at bit 95,
  DIS_USB_OTG_DOWNLOAD_MODE at bit 159), straddling ranges (internal extractor).
- SPI_BOOT_CRYPT_CNT values 0, 1, 3, 7 and all 8 values for parity.
- Every finding on and off; unknown purposes 12..15; unsupported chips; length 0/23/24/25.
- proptest: total, never panics, findings ≤ capacity; fuzz target over bytes.

## Validation status

NOT_RUN. Nothing compiled, tested or run on hardware.
