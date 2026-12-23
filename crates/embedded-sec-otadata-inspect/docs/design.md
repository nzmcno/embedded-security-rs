# Design

## Problem

Tell from a supplied otadata dump which entry is active, what boots next, and whether an
update is corrupt, unconfirmed or rolled back. Full problem statement, evidence and format
facts: `../../specifications/otadata-inspect.md`.

## Non-goals

No writing, repair or slot switching; no flash access; no decryption; no image checks; no
partition table parsing; no anti-rollback, TEE otadata, GPIO or deep-sleep boot paths.

## Evidence of gap (links, date checked)

Checked 2026-12-20, re-checked 2026-12-23. The Rust candidates are device-side updaters:
`esp-bootloader-esp-idf` 0.7.0, `esp-hal-ota` 0.7.2, `esp-ota` 0.2.2, `esp-ota-nostd` 0.1.0.
`rustyfarian-esp-hal-network` 0.10.0 mirrors the bootloader's selection, but privately and
inside a chip-bound driver crate. Negative search results are not proof of absence.

## Public API

| Module | Items |
|---|---|
| `crc` | `crc32_le`, `ota_select_crc`, `OTA_SELECT_CRC_SEED` |
| `state` | `OtaImageState`, `STATE_*` |
| `entry` | `SelectEntry`, `EntryCondition` |
| `otadata` | `parse_otadata`, `OtaData`, `EntryIndex` |
| `boot` | `predict_boot`, `slot_for_sequence`, `BootContext`, `RollbackConfig`, `BootPrediction`, `BootTarget`, `DefaultReason`, `DefaultApp` |
| `layout` | `AppPartition`, `AppLayout` |
| `finding` | `Finding`, `Severity`, `FindingList` |
| `assess` | `inspect`, `assess`, `assess_with_layout`, `Report`, `Posture` |

## Decisions

- **Two bootloader predicates are kept apart.** `ota_select_invalid` ignores the CRC,
  `ota_select_valid` does not. Two corrupt entries therefore reach the default app by a
  different path (`DefaultReason::CrcMismatch`) that never rewrites entry 0.
- **Stored state vs. next boot.** `Posture` and `active_entry` describe the stored bytes;
  `predict_boot` applies the rollback rewrites first.
- **Unknown rollback configuration** is computed both ways. The "disabled" result (the
  ESP-IDF default) is returned with `depends_on_rollback`.
- **Undefined states** are kept as `Unknown(u32)` and treated as bootable, as in ESP-IDF.
- **Label, state and slot findings only for CRC-valid sequences**, to avoid noise from
  corrupt or encrypted data.
- **Slot count is supplied by the caller**, as a number or as `AppLayout`. There is no
  dependency on `embedded-sec-partition-inspect`; its entries map to `AppPartition` by label
  and subtype.
- **The bootloader and app API count OTA apps differently** (all vs. contiguous from
  `ota_0`). Both are exposed and compared.

## Input/output formats

See the "Format facts" section of the specification.

## Invariants

- `parse_otadata(b)` is `Ok` iff `b.len() >= 0x2000`.
- A predicted `BootTarget::Ota` names an entry that is valid and not marked aborted; its slot
  is below the OTA app count.
- One assessment yields at most 21 findings: per entry 6 (sequence, state, rollback state,
  slot, label, tail), plus posture 2, pair 1, newest 1, active 1, fallback 1, layout 2,
  no OTA apps 1. `MAX_FINDINGS` is 24.

## Resource limits (estimates)

`Report` about 450 bytes on a 32-bit target. Work is constant for the two entries, linear in
the 8 KiB image, and at most about 32 passes over a supplied layout per lookup.

## Error model

`Error::Truncated { needed, actual }` only. Content problems are data or findings.

## Dependencies and features

None at runtime, no features. `proptest` (dev), `libfuzzer-sys` (fuzz).

## Threat model

The dump is untrusted. Fixed offsets with checked access, no allocation, no recursion. A
crafted entry with a correct CRC is indistinguishable from a genuine one; findings describe
what the bootloader would do, not who wrote the data.

## Open questions

- Behaviour of releases other than v6.1.1 was not compared.
- How a decrypted dump presents erased flash is inferred, not observed.
