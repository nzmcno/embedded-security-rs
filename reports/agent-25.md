# Report agent-25 — efuse-posture

Date: 2026-12-19/20. Phase: authoring only. Nothing was compiled, run or tested. No git operations.

## Decision

| Capability | Decision | Output |
|---|---|---|
| efuse-posture (P1) | CREATE `embedded-sec-efuse-posture` | crate (30 files) + `specifications/efuse-posture.md` + `tasks/efuse-posture.md` |

## Research evidence (2026-12-19)

- ESP-IDF **v6.1.1** (latest release; tag object `28569fea…`, commit `051e4c4eb20346e043cdd47bc388fde75ff8af63`), Apache-2.0, fetched raw from GitHub:
  `components/efuse/esp32s3/esp_efuse_table.csv` (SHA-256 `cdbede45…c248a6`), `esp_efuse_chip.h` (purposes 0..11),
  `esp_efuse_utility.c` (BLOCK0 = `EFUSE_RD_WR_DIS_REG`..`EFUSE_RD_REPEAT_DATA4_REG`), `soc/esp32s3/register/soc/efuse_reg.h`
  (every row's `_S` shift cross-checked), `soc_caps.h` (BLOCK9 XTS quirk, 3 digests, soft JTAG), `flash_encrypt.c` /
  `secure_boot.c` (`*_cfg_verify_release_mode` rules), `esp_efuse_api_key.c` (`esp_efuse_write_key` read-protects XTS/HMAC,
  write-protects key + purpose; refuses XTS in BLOCK9), `esp_efuse_fields.c` (secure version = popcount; FE = parity).
- ESP-IDF v6.1.1 ESP32-S3 docs: Flash Encryption (development vs release eFuses), Secure Boot v2 (eFuse usage, revocation,
  read-protect restriction), Security Overview (JTAG, UART download mode), eFuse Manager (BLOCK9 erratum).
- ESP32-S3 TRM v1.8 (PDF, 2026-12-19): Table 5.3-1/5.3-2/5.3-3, §5.3.1.1/5.3.1.2, §5.3.3 Table 5.3-4 + register summary
  (BLOCK0 data registers 0..5 at 0x2C..0x40), ch. 8 (download/secure download/direct boot), Table 8.5-1 (JTAG source),
  §21.2.2 (soft JTAG disable).
- Existing crates: esp-hal 1.3.0 `efuse` (hardware reads with `unsafe` volatile access, `#[instability::unstable]`,
  `flash_encryption()` bool; MSRV 1.100; field constants agree with my word mapping); espflash 4.7.0 (`std`, serial,
  MSRV 1.95, `SecurityInfo` display only); esptools (bundles GPL binaries; not consulted); `efuse` 0.1.0 (unrelated).
  crates.io searches: `efuse`, `esp32 efuse`, `esp-efuse`, `espefuse`, `efuse parser`. Negative search ≠ absence.
- esptool/espefuse/espsecure (GPL-2.0) source was **not** read.

## Design summary

- Word order: `[RD_WR_DIS, RD_REPEAT_DATA0..4]`; bytes = 24, LE per word. CSV bit n → word n/32, bit n%32.
- 29-row table (`ESP32S3_BLOCK0_FIELDS`), each row commented with its CSV line; `WrDisBit` (23 named bits from CSV `WR_DIS.*`),
  RD_DIS bit n = BLOCK_KEYn, bit 6 = BLOCK10.
- `Posture` stores only chip + words; all states computed. FE release = odd parity ∧ DIS_DOWNLOAD_MANUAL_ENCRYPT ∧
  (WR_DIS bit 4 ∨ cnt = 0b111). JTAG per source: hard / soft (odd SOFT_DIS_JTAG) / enabled. Download: disabled / secure / enabled.
- 21 findings `EFP-001..021` with fixed severity, rustdoc citing the doc section or ESP-IDF function; worst case 33 ≤ capacity 40.
- Zero runtime dependencies; no `unsafe`, no heap, no indexing in library code (`get`/`get_mut` only), no recursion.

## Static self-review findings (fixed)

1. Intra-doc links `crate::assess` are ambiguous (private module `assess` and re-exported fn `assess`) → `fn@crate::assess`
   in `finding.rs`, `posture.rs`, `lib.rs`.
2. Worst-case finding bound was stated as 34 (12 device-level); EFP-005/006 and EFP-007 are mutually exclusive (an odd
   soft count makes every non-hard source SoftDisabled), so the bound is 33 — fixed in docs, spec, proptest, and the
   unit test now constructs the exact 33-finding case plus the soft-disable variant (32).
3. `Block0::to_le_bytes` used `copy_from_slice` (panic path in theory) → element-wise zip.
4. proptest `match` arms containing `prop_assert!` wrapped in blocks (macro expands to an `if` statement).
5. proptest comments corrected (digest-slot vs device ordering; EFP-001/002 relation).

Checked: `#![no_std]`, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`; all public items documented; no
`unwrap`/`expect`/`panic!`/indexing before the `#[cfg(test)]` modules (grep-verified); MSRV 1.81 APIs only
(`is_some_and` 1.70, let-else 1.65 in fuzz, `core::error::Error` 1.81; no `is_multiple_of`, let-chains, `is_none_or`);
every shift amount < 32; all `as` casts are masked first; imports cross-checked per module; README/example/tests use the
actual API names.

## Unresolved issues / assumptions

- Nothing compiled. Riskiest constructs: `const` slice of `FieldDef::new(..)` rows; `[(&[u32], bool); 7]` literal
  coercions in a unit test; `Vec<FindingCode> == &[FindingCode]` comparisons in tests; proptest `any::<[u32; 6]>()`.
- Assumption: odd `SOFT_DIS_JTAG` disables both pad and USB JTAG (implied by ESP-IDF release checks, not stated explicitly).
- Assumption: `DIS_USB_SERIAL_JTAG` alone is not treated as disabling USB JTAG (conservative; may under-report).
- `secure_version()` counts all 16 bits; ESP-IDF's `CONFIG_BOOTLOADER_APP_SEC_VER_SIZE_EFUSE_FIELD` may use fewer.
- EFP-010/011/017 are evaluated for active digest slots even when Secure Boot is off (pre-provisioning state); duplicate
  digest purposes are only evaluated for the first block (ESP-IDF `esp_efuse_find_purpose` semantics).
- Whether a USER-purpose key block holds data is unknowable from BLOCK0; not reported.
- No real device data was used; fixtures are synthetic and hand-derived. Hardware comparison is pending.
