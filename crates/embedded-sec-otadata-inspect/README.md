# embedded-sec-otadata-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

`no_std`, read-only inspector for **supplied** bytes of an ESP-IDF OTA data partition
(`data/ota`, "otadata", 0x2000 bytes). It decodes both `esp_ota_select_entry_t` records,
checks their CRC, applies the bootloader's rules to find the active entry, predicts which
app boots first, and reports typed findings: corrupt or erased entries, updates that were
never confirmed or were rolled back, sequence edge values, and slots without a partition.
For authorized, defensive review of devices and images you are permitted to examine.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (unverified) |

## Features

No Cargo features; no runtime dependencies; no allocation.

## Example

```rust,ignore
use embedded_sec_otadata_inspect::{inspect, BootContext, RollbackConfig};

let ctx = BootContext::new()
    .with_ota_app_count(2)                       // app partitions with subtype 0x10..=0x1F
    .with_factory(true)
    .with_rollback(RollbackConfig::Enabled);     // CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
let report = inspect(otadata_bytes, &ctx)?;

report.posture;                                  // Erased | Active(..) | NoValidEntry | Unverifiable
report.prediction.target.ota_slot();             // Some(n): ota_n is tried first
for f in report.findings.iter() {
    println!("[{:?}] {} {f}", f.severity(), f.code());
}
```

Every part of `BootContext` is optional; what depends on an unknown part stays open (for
example `slot: None`). With the app partitions at hand, `assess_with_layout` derives the
context and also reports gaps and duplicates in the `ota_N` subtypes. See
`examples/inspect_otadata.rs`.

## How the boot slot is derived (ESP-IDF v6.1.1)

1. With rollback enabled, every `PENDING_VERIFY` entry becomes `ABORTED`.
2. An entry is valid if `ota_seq != 0xFFFFFFFF`, the CRC over `ota_seq` matches, and the
   state is neither `INVALID` nor `ABORTED`. Undefined state values are accepted.
3. The valid entry with the higher sequence is active (entry 0 on a tie). Slot =
   `(ota_seq - 1) % number_of_ota_apps`.
4. Without a valid entry the factory app boots or, if there is none, the first OTA app.

A rejected entry can therefore never be the active one. `LATEST_ENTRY_REJECTED` reports the
case that is usually meant by that: the entry with the highest sequence is rejected.

## Findings

Codes are stable. The full table is in `../../specifications/otadata-inspect.md`.

| Severity | Codes |
|---|---|
| Medium | `NO_VALID_ENTRY`, `ENTRY_CRC_MISMATCH`, `UNKNOWN_OTA_STATE`, `PENDING_VERIFY_LEFT` (active entry), `FALLBACK_BOOTS_REJECTED_SLOT`, `SLOT_WITHOUT_PARTITION`, `OTA_COUNT_MISMATCH`, `DUPLICATE_OTA_SUBTYPE` |
| Low | `SEQUENCE_ERASED_NOT_BLANK`, `SEQUENCE_ZERO_WRAPS`, `SEQUENCE_NEAR_U32_MAX`, `DUPLICATE_SEQUENCE`, `PENDING_VERIFY_LEFT` (inactive entry), `ROLLBACK_STATE_WITHOUT_ROLLBACK`, `LATEST_ENTRY_REJECTED`, `ROLLBACK_SAME_SLOT`, `SECTOR_TAIL_NOT_ERASED` |
| Info | `OTADATA_ERASED`, `NO_ENTRY_VERIFIES`, `ACTIVE_NEW_UNBOOTED`, `ACTIVE_UNMONITORED`, `SEQ_LABEL_NON_DEFAULT`, `OTADATA_WITHOUT_OTA_APPS` |

## Resource use (estimates, not measurements)

- `OtaData` about 80 bytes, `Report` about 450 bytes (24 findings of about 16 bytes).
- One pass over 8 KiB to check the sector tails; bit-wise CRC over 4 bytes per entry. With
  `OtaData::from_entries` only the two 32-byte entries are needed.
- No heap, no recursion.

## Limitations and unsupported cases

- Only the bootloader's *first* choice is predicted. If that slot has no partition or its
  image fails verification, the bootloader tries lower slots, the factory app and then higher
  slots. Images are not read.
- Not modelled: `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` (eFuse secure version), GPIO factory
  reset and test app, deep-sleep fast boot, custom bootloaders, TEE OTA data.
- The CRC is no authentication: anyone who can write the partition can produce a valid entry.
- With flash encryption the partition is always encrypted. A raw dump is reported as
  `Unverifiable`; the crate does not decrypt. In a decrypted dump, erased flash does not
  read as `0xFF`, so expect `SECTOR_TAIL_NOT_ERASED` (inference, not tested).
- Rules follow ESP-IDF v6.1.1 as read on 2026-12-23; other releases may differ.

## Reused crates vs. new code

- Reused: none at runtime.
- New: decoder, CRC (ROM semantics), boot prediction and findings, written from Espressif's
  public Apache-2.0 sources (facts only). `esp-bootloader-esp-idf`, `esp-hal-ota`, `esp-ota`,
  `esp-ota-nostd` and `rustyfarian-esp-hal-network` are device-side updaters; see
  `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
