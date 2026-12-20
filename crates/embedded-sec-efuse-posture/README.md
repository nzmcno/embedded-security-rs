# embedded-sec-efuse-posture

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Interprets **supplied** ESP32-S3 eFuse BLOCK0 words (the system/security parameter block)
into a typed security posture — flash encryption (disabled / development / release),
Secure Boot v2 digest slots and revocation, pad/USB JTAG (enabled / soft / hard), ROM
download mode (enabled / secure / disabled), anti-rollback version, key-block purposes and
read/write protection — and evaluates 21 rules with stable codes (`EFP-001`..`EFP-021`),
each citing the ESP-IDF / TRM section it comes from. For authorised assessment and device
self-checks: it reports posture only. It does not read or program eFuses and contains no
guidance on bypassing or attacking eFuse protections.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (interprets supplied words; names no HAL/PAC type) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none |
| MSRV | 1.81 (edition 2021) |
| Chips | ESP32-S3 only (others return `Error::UnsupportedChip`) |
| Layout source | ESP-IDF v6.1.1 `components/efuse/esp32s3/esp_efuse_table.csv`; ESP32-S3 TRM v1.8 ch. 5 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | no API change (template parity) |
| `std` | no | implies `alloc`; no API change |

## Input

Six `u32` words in register order — index 0 `EFUSE_RD_WR_DIS_REG` (0x2C), 1..=5
`EFUSE_RD_REPEAT_DATA0_REG`..`EFUSE_RD_REPEAT_DATA4_REG` (0x30..0x40) — or the same as 24
bytes, each word little-endian, word 0 first. CSV bit `n` = word `n / 32`, bit `n % 32`.

## Example

```rust,ignore
use embedded_sec_efuse_posture::{decode, Block0, Chip, FindingCode};

let words: [u32; 6] = read_block0_somehow();          // caller-supplied
let posture = decode(Chip::Esp32S3, &Block0::from_words(words))?;
println!("{}", posture.report());                     // posture + findings
if posture.findings().contains(FindingCode::SecretKeyNotReadProtected) { /* ... */ }
```

See `examples/posture_report.rs`.

## Findings

| Code | Severity | Meaning |
|---|---|---|
| EFP-001 | High | flash encryption disabled (even `SPI_BOOT_CRYPT_CNT` popcount) |
| EFP-002 | High | flash encryption in development mode |
| EFP-003 | High | secure boot disabled |
| EFP-004 | High | secure boot enabled without an active digest slot |
| EFP-005 / 006 | High | pad / USB JTAG not disabled |
| EFP-007 | Medium | JTAG relies on an incomplete soft disable |
| EFP-008 | High | ROM download mode unrestricted (neither disabled nor secure) |
| EFP-009 | Critical | XTS-AES/HMAC key block not read-protected |
| EFP-010 / 011 | Medium | security key block / its purpose not write-protected |
| EFP-012 | Medium | secure boot on, `RD_DIS` not write-protected |
| EFP-013 | Low | flash encryption on, `WR_DIS` bit 2 group not write-protected |
| EFP-014 | Medium | flash encryption on, cache still enabled in download mode |
| EFP-015 | Medium | FE or SB on, direct boot not disabled |
| EFP-016 | Low | unused digest slot not revoked |
| EFP-017 | Medium | active digest block read-protected |
| EFP-018 | Medium | XTS-AES purpose on BLOCK_KEY5 (hardware erratum) |
| EFP-019 | Medium | inconsistent XTS-AES key purposes |
| EFP-020 | Low | reserved/unknown key purpose |
| EFP-021 | Info | aggressive key revocation off |

Exact conditions and sources are in the rustdoc of `FindingCode` and in
`../../specifications/efuse-posture.md`.

## Resource use (estimates, not measurements)

`Block0` 24 B, `Posture` 28 B, `Findings` (capacity 40) ≈ 130 B, `Report` ≈ `Findings` +
one pointer. No heap, no recursion; loops are bounded by 32 bits, 6 key blocks, 3 digest
slots or the 29-row field table.

## Limitations and unsupported cases

- ESP32-S3 only. The words' provenance (read on device, attested) is the caller's concern:
  a forged dump decodes to whatever posture it claims.
- Only security fields are decoded; flash/PSRAM pad config, VDD_SPI, watchdog, UART print
  control, flash ECC, wafer/package versions and word 5 are not interpreted.
- Soft JTAG disable is assumed to cover both pad and USB JTAG; `DIS_USB_SERIAL_JTAG` is
  reported but not counted as disabling USB JTAG (conservative).
- `secure_version()` counts all 16 `SECURE_VERSION` bits; ESP-IDF may be configured to use
  fewer.
- Whether a USER-purpose key block is empty cannot be known from BLOCK0 and is not reported.
- Nothing has been compared against a real chip or against ESP-IDF's `espefuse summary`
  output yet (see `docs/validation.md`).

## Reused crates vs. new code

No runtime dependencies. esp-hal 1.3.0 reads eFuses on-chip (unsafe, hardware-bound,
unstable API) and espflash 4.7.0 reads them over serial (`std`, MSRV 1.95); neither offers
a posture/findings layer over supplied words. All code here is new; facts come from
Apache-2.0 ESP-IDF sources and Espressif's public TRM/docs (see THIRD_PARTY_NOTICES.md).

## License

Licensed under either of MIT or Apache-2.0 at your option.
