# Specification: embedded-sec-otadata-inspect

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-31 |

## Problem

An ESP-IDF device with OTA updates keeps a small "OTA data" partition (`data/ota`,
usually 0x2000 bytes: two 4 KiB flash sectors). Each sector starts with a 32-byte
`esp_ota_select_entry_t` that records an OTA sequence number and an app image state.
The second-stage bootloader picks the entry with the highest valid sequence number and
boots OTA app slot `(ota_seq - 1) % number_of_ota_app_partitions`; with app rollback
enabled it also rewrites states (`NEW -> PENDING_VERIFY`, `PENDING_VERIFY -> ABORTED`).

An assessor holding a **supplied** dump of this partition (from an image they are
authorized to examine) wants to know, without running the device: which entry is
active, which slot will boot, whether entries are erased, corrupt (CRC) or rejected,
whether an update was left unconfirmed (`PENDING_VERIFY`) or was rolled back, whether
the sequence number is at an arithmetic edge, and whether the partition table's OTA app
layout is consistent with what the otadata selects. No existing Rust crate answers this
read-only, target-neutral and with typed findings (see Evidence).

## Non-goals

- No writing, repair or "set boot partition" operation; no flash access (caller supplies
  bytes or the two 32-byte entries).
- No decryption. With flash encryption enabled ESP-IDF always encrypts the otadata
  partition (`esp_partition/partition.c`, `is_partition_encrypted`), so a raw flash dump
  is ciphertext; the crate reports it as unverifiable, it does not decrypt it.
- No modelling of `CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` (eFuse secure-version checks,
  different initial-state handling) or of the TEE OTA data (`tee_ota`). Documented as
  limitations.
- No modelling of paths that bypass the normal selection: GPIO factory reset / test app
  (`CONFIG_BOOTLOADER_FACTORY_RESET`, `CONFIG_BOOTLOADER_APP_TEST`, `bootloader_start.c`)
  and `CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP`. Documented as limitations.
- No validation of the app images themselves (the bootloader walks other slots when the
  selected image fails to load; only the first choice is predicted).
- No partition-table parsing: the optional layout cross-check takes plain
  `(label, subtype)` data. `embedded-sec-partition-inspect` can supply it, but there is
  no dependency on it.

## Evidence of gap

Checked 2026-12-20, versions and sources re-checked 2026-12-23. crates.io API queries (`https://crates.io/api/v1/crates?q=<terms>`):
`otadata`, `esp ota`, `esp-ota`, `ota data partition`, `esp-bootloader`, `ota select`.
Crate sources were downloaded from `static.crates.io` and read as data (not built).
Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| esp-bootloader-esp-idf | 0.7.0 | https://crates.io/crates/esp-bootloader-esp-idf, https://github.com/esp-rs/esp-hal | Device-side partition table and OTA API (`ota::Ota`) over esp-hal flash; reads and writes otadata | Requires a chip feature, esp-hal (`unstable-hal`), edition 2024, `rust-version = "1.100.0"`, `unsafe` struct casts. `current_app_partition` picks the highest sequence without looking at the state (after a rollback it names the ABORTED slot), and one entry with a bad CRC or an unknown state makes the whole call fail (`OtaSelectEntry::read`), so it does not reproduce the bootloader's choice for corrupt/rejected entries. No findings, no supplied-bytes analysis | MIT OR Apache-2.0 (Cargo.toml) |
| esp-hal-ota | 0.7.2 | https://crates.io/crates/esp-hal-ota, https://github.com/filipton/esp-hal-ota | esp-hal OTA updater; writes otadata | Chip-specific PAC deps, edition 2024, updater not inspector, no findings | MIT (Cargo.toml) |
| esp-ota | 0.2.2 | https://crates.io/crates/esp-ota, https://github.com/faern/esp-ota | OTA via `esp-idf-sys` FFI | std/ESP-IDF only, on-device, no otadata decoding | MIT OR Apache-2.0 (Cargo.toml) |
| esp-ota-nostd | 0.1.0 | https://crates.io/crates/esp-ota-nostd | no_std read/write of otadata over `embedded-storage` | Updater; async storage traits, `log`, `esp-partition-table`; no rollback-state analysis, no findings | MIT (Cargo.toml) |
| rustyfarian-esp-hal-network | 0.10.0 | https://crates.io/crates/rustyfarian-esp-hal-network, https://github.com/datenkollektiv/rustyfarian-network | Network/OTA drivers. `src/ota/activation.rs` mirrors the bootloader's entry selection (CRC, INVALID/ABORTED, tie rule) correctly | That code is `pub(super)`, behind an OTA feature of a chip-bound driver crate (`rust-version = "1.95"`, alloc); no pending/rollback prediction, no findings, not reusable | MIT OR Apache-2.0 (Cargo.toml) |
| ESP-IDF `otatool.py` | v6.1.1 | https://github.com/espressif/esp-idf/blob/v6.1.1/components/app_update/otatool.py | Host Python: prints seq/crc, switches slots | Python, device-oriented, ignores state and label | Apache-2.0 |

Decision: **CREATE** a small read-only analysis layer. REUSE is not possible (the
candidates are device updaters bound to flash drivers/chips; the one matching selection
routine is private), WRAP/EXTEND would pull chip HALs into a portable crate.

## Format facts (ESP-IDF v6.1.1, Apache-2.0, read 2026-12-20, re-verified 2026-12-23)

Sources: `components/bootloader_support/include/esp_flash_partitions.h`,
`components/bootloader_support/src/bootloader_common_loader.c`,
`components/bootloader_support/src/bootloader_utility.c`,
`components/bootloader_support/private_include/bootloader_config.h`,
`components/bootloader/subproject/main/bootloader_start.c`,
`components/app_update/esp_ota_ops.c`, `components/app_update/otatool.py`,
`components/esp_rom/include/esp_rom_crc.h`, `components/esp_partition/partition.c`,
Programming Guide "Over The Air Updates (OTA)" (ESP32-S3, v6.1.1).

- Entry `esp_ota_select_entry_t`, 32 bytes, little-endian: `ota_seq` u32 @0,
  `seq_label[20]` @4, `ota_state` u32 @24, `crc` u32 @28. Entry 0 at partition offset
  0x0, entry 1 at 0x1000 (bootloader uses `SPI_SEC_SIZE`, app uses the partition erase
  size). The bootloader refuses an otadata partition smaller than 0x2000 bytes.
- CRC: `bootloader_common_ota_select_crc` = `esp_rom_crc32_le(UINT32_MAX, &ota_seq, 4)`,
  i.e. CRC-32 (reflected poly 0x04C11DB7 / 0xEDB88320) over the 4 little-endian bytes of
  `ota_seq` **only**; the ROM helper inverts seed and result, so the register starts at
  0 and the output is inverted (`otatool.py`: `binascii.crc32(pack('I', seq), 0xFFFFFFFF)`).
  Parameters: width 32, poly 0x04C11DB7, init 0, refin/refout true, xorout 0xFFFFFFFF.
  Hand-derived values: seq 0 -> 0xFFFFFFFF, 1 -> 0x4743989A, 2 -> 0x55F63774,
  3 -> 0xED4A5011, 4 -> 0x709D68A8 (derivation in `src/crc.rs`).
- States `esp_ota_img_states_t`: NEW 0, PENDING_VERIFY 1, VALID 2, INVALID 3, ABORTED 4,
  UNDEFINED 0xFFFFFFFF. Other values are not defined.
- `ota_select_invalid(s)` = `seq == 0xFFFFFFFF || state == INVALID || state == ABORTED`;
  `ota_select_valid(s)` = `!invalid && crc == crc(seq)`. Unknown states are therefore
  treated as bootable.
- Active entry (`bootloader_common_select_otadata(.., max = true)`): both valid ->
  the one with the larger `ota_seq` (tie -> entry 0); one valid -> it; none -> -1.
- Slot: `(ota_seq - 1) % app_count` in u32 arithmetic (seq 0 wraps to 0xFFFFFFFF).
  Bootloader `app_count` = number of app partitions with subtype 0x10..=0x1F
  (duplicates counted); the app API `esp_ota_get_app_partition_count` counts contiguous
  `ota_0, ota_1, ...` only. `index_to_partition` requires `index < 16` and
  `index < app_count`; a missing slot has size 0 and is skipped.
- Bootloader selection (non-anti-rollback build): with rollback enabled, every entry
  whose state is PENDING_VERIFY is rewritten to ABORTED first (its CRC is not checked). If both entries are
  "invalid" or `app_count == 0` -> factory if present, else ota_0 (and if both entries
  have `seq == 0xFFFFFFFF` or a bad CRC, after loading `ota_N` and before starting it, it
  writes entry 0 = {seq N+1, VALID}; that VALID is no confirmation by the app). Otherwise active entry -> slot (with rollback enabled a
  NEW active entry becomes PENDING_VERIFY); no active entry -> factory, or without
  factory a scan starting at ota_0. With `app_count == 0` and no factory nothing but the
  test app can boot.
- "Both invalid" does not look at the CRC. Two corrupt entries with acceptable states
  therefore take the "no active entry" path, which never repairs entry 0.
- Writers: `esp_ota_set_boot_partition` erases one sector and writes state NEW (rollback
  enabled) or UNDEFINED; the label is carried over unchanged (erased = 0xFF). Target: the
  active entry itself with an unchanged sequence if it already selects the requested slot;
  otherwise the non-active entry with the smallest `((slot + 1) % n) + i * n` >= current
  (u32 arithmetic); entry 0 with `slot + 1` if there is no active entry. Selecting the
  factory app erases the whole partition. A switch raises the sequence by at most
  `n - 1 <= 15`, so from 0xFFFFFFF0 on it can reach 0xFFFFFFFF (erased marker) or wrap.
- Not listed above, noted by reviewer-31: `esp_ota_begin` can erase the inactive entry, and
  `esp_ota_mark_app_valid_cancel_rollback` / `esp_ota_mark_app_invalid_rollback` rewrite the
  state of the active entry with an unchanged sequence.
- `otatool.py switch_ota_partition` rewrites only `ota_seq` and `crc`; a stale state in the
  reused sector survives. A rejected newest entry is thus *consistent with* a rollback, not
  proof of one.
- With flash encryption enabled, otadata is always encrypted (`partition.c`). Inference, not
  tested: a raw dump shows ciphertext entries and 0xFF tails; a dump read through the
  decrypting path shows non-0xFF bytes wherever the flash is erased.

## Public API (sketch)

```rust,ignore
pub const ENTRY_SIZE: usize = 32;
pub const SECTOR_SIZE: usize = 0x1000;
pub const OTADATA_MIN_LEN: usize = 0x2000;
pub const MAX_OTA_SLOTS: u8 = 16;
pub const SEQUENCE_ERASED: u32 = u32::MAX;

pub const fn crc32_le(seed: u32, data: &[u8]) -> u32;      // esp_rom_crc32_le semantics
pub const fn ota_select_crc(sequence: u32) -> u32;
pub const fn slot_for_sequence(sequence: u32, ota_app_count: u8) -> Option<u8>;

pub enum OtaImageState { New, PendingVerify, Valid, Invalid, Aborted, Undefined, Unknown(u32) }
pub struct SelectEntry { .. }       // parse, from_bytes, sequence, seq_label, state, stored_crc,
                                    // computed_crc, is_erased, is_verified, is_valid, condition
pub enum EntryCondition { Erased, SequenceErased, CrcMismatch, Rejected, Valid }
pub enum EntryIndex { First, Second }
pub struct OtaData { .. }           // from_entries, entry, entries, tail_is_erased,
                                    // active_entry, newest_verified_entry
pub fn parse_otadata(bytes: &[u8]) -> Result<OtaData, Error>;

pub enum RollbackConfig { Unknown, Disabled, Enabled }
pub struct BootContext { .. }       // new().with_ota_app_count(n).with_factory(b).with_rollback(c)
pub struct BootPrediction { target, pending_marked_aborted: [bool; 2], new_marked_pending,
                            initial_rewrite, depends_on_rollback }
pub enum BootTarget { Ota { entry, sequence, slot: Option<u8> }, Default { reason, app } }
pub enum DefaultReason { NoSelectableEntry, CrcMismatch, NoOtaApps }
pub enum DefaultApp { Factory, FirstOta, NoneBootable, Unknown }
pub fn predict_boot(data: &OtaData, ctx: &BootContext) -> BootPrediction;

pub struct AppPartition<'a> { label: &'a str, subtype: u8 }
pub struct AppLayout<'a> { .. }     // from_partitions, ota_app_count, contiguous_ota_count,
                                    // duplicate_slots, partition_for_slot, partition_for_target

pub enum Posture { Erased, Active(EntryIndex), NoValidEntry, Unverifiable }
pub enum Finding { .. }             // code() -> &'static str, severity(), Display
pub struct FindingList { .. }       // fixed capacity MAX_FINDINGS = 24
pub struct Report { posture, prediction, findings }
pub fn assess(data: &OtaData, ctx: &BootContext) -> Report;
pub fn assess_with_layout(data: &OtaData, layout: &AppLayout<'_>, rollback: RollbackConfig) -> Report;
pub fn inspect(bytes: &[u8], ctx: &BootContext) -> Result<Report, Error>;
```

There is deliberately no public constructor from field values and no encoder: the crate
only reads.

## Input/output formats

Input: the otadata partition bytes, at least 0x2000; bytes beyond 0x2000 are ignored
(ESP-IDF reads only the two entries). Alternatively the two 32-byte entries
(`OtaData::from_entries`, e.g. read on-device from offsets 0x0 and 0x1000), in which case
sector tails are "not inspected". Output: typed values and a bounded finding list; every
finding has a stable code string.

| Code | Severity | Meaning |
|---|---|---|
| `OTADATA_ERASED` | Info | both entries erased: initial state, bootloader default (factory, else ota_0) |
| `NO_VALID_ENTRY` | Medium | data present but no entry is valid: bootloader default. The bootloader never treats an INVALID/ABORTED entry as active, so "rejected active entry" appears as this or as `LATEST_ENTRY_REJECTED` |
| `NO_ENTRY_VERIFIES` | Info | additionally, no entry holds a CRC-valid sequence: corruption, foreign data or flash-encrypted dump |
| `ENTRY_CRC_MISMATCH` | Medium | entry with a sequence but wrong CRC: ignored by the bootloader |
| `SEQUENCE_ERASED_NOT_BLANK` | Low | `ota_seq == 0xFFFFFFFF` but other bytes written |
| `SEQUENCE_ZERO_WRAPS` | Low | valid entry with sequence 0: `0 - 1` wraps, slot `0xFFFFFFFF % n` |
| `SEQUENCE_NEAR_U32_MAX` | Low | sequence >= 0xFFFFFFF0: the next slot switch can wrap or hit the erased marker |
| `DUPLICATE_SEQUENCE` | Low | both valid entries share a sequence (entry 0 wins) |
| `UNKNOWN_OTA_STATE` | Medium | CRC-valid entry with an undefined state: treated as bootable |
| `PENDING_VERIFY_LEFT` | Medium (active) / Low | booted but never confirmed; next boot with rollback aborts it |
| `ACTIVE_NEW_UNBOOTED` | Info | active entry NEW: update staged, not yet booted by a rollback-enabled bootloader |
| `ACTIVE_UNMONITORED` | Info | rollback enabled but active state UNDEFINED |
| `ROLLBACK_STATE_WITHOUT_ROLLBACK` | Low | NEW/PENDING_VERIFY present while caller says rollback disabled |
| `LATEST_ENTRY_REJECTED` | Low | highest-sequence verified entry is INVALID/ABORTED: consistent with a rolled-back update |
| `ROLLBACK_SAME_SLOT` | Low | both valid entries map to the same slot: no distinct rollback image |
| `FALLBACK_BOOTS_REJECTED_SLOT` | Medium | no factory, and the default boot goes to a slot whose entry is (or is about to be) rejected: ota_0, or the lowest slot present in the supplied layout |
| `SEQ_LABEL_NON_DEFAULT` | Info | `seq_label` of a CRC-valid entry not erased (the v6.1.1 sources read never set it) |
| `SECTOR_TAIL_NOT_ERASED` | Low | bytes after the entry in its sector not 0xFF (expected in decrypted dumps of flash-encrypted devices) |
| `SLOT_WITHOUT_PARTITION` | Medium | sequence implies a slot >= 16 or one the supplied layout lacks |
| `OTA_COUNT_MISMATCH` | Medium | bootloader OTA count != contiguous count used by the app API (gaps/duplicates) |
| `DUPLICATE_OTA_SUBTYPE` | Medium | two app partitions with the same `ota_N` subtype |
| `OTADATA_WITHOUT_OTA_APPS` | Info | verified entries but the layout has no OTA app partitions |

## Invariants

- No panics on any input; all reads bounds-checked; no allocation; no recursion.
- `parse_otadata(b)` is `Ok` iff `b.len() >= 0x2000`.
- `OtaData::active_entry` equals ESP-IDF `bootloader_common_get_active_otadata`.
- `slot_for_sequence(s, n) == ((s - 1) mod 2^32) mod n` for `n > 0`, `None` for 0.
- A predicted `BootTarget::Ota` always names an entry that is valid after the modelled
  rollback rewrites; its slot is `< n` when `n` is known.
- One assessment makes at most 21 findings (6 per entry, 9 global); `FindingList` holds 24,
  and overflow would increment `dropped`.

## Resource limits

`OtaData` about 80 bytes; `Report` about 450 bytes (estimate, 24 findings of ~16 bytes);
parsing scans at most 8 KiB once; CRC over 4 bytes per entry. Stack well under 1 KiB
(estimate, not measured).

## Error model

`Error::Truncated { needed, actual }` (`#[non_exhaustive]`, `Copy`, `Display`,
`core::error::Error`). Everything else is reported as data or findings, not errors.

## Dependencies / features

No runtime dependencies, no features. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.
CRC tests use hand-derived values and the published CRC-32/ISO-HDLC check value.

## Licensing rationale

Independently written from ESP-IDF (Apache-2.0) sources and documentation; facts
(layout, constants, decision rules) paraphrased and cited, no code copied. Package is
`MIT OR Apache-2.0`.

## Threat model

Input is adversarial (fuzzed, corrupted or crafted dumps). Risks: panics, out-of-bounds
reads, unbounded work, misleading conclusions. Mitigations: fixed offsets with checked
access, constant work, predictions documented as "first choice of the non-anti-rollback
bootloader" with explicit unknowns (`Option`, `RollbackConfig::Unknown`). The otadata
holds no secrets; `seq_label` bytes are exposed as raw data only.

## Synthetic examples

- Erased 0x2000 bytes of 0xFF -> `Posture::Erased`, `OTADATA_ERASED`, default target.
- Entry 0 = {seq 1, VALID}, entry 1 erased, 2 OTA apps -> active entry 0, slot 0.
- Entry 0 = {seq 1, VALID}, entry 1 = {seq 2, PENDING_VERIFY}, rollback enabled ->
  entry 1 marked ABORTED, boot slot 0 from entry 0, `PENDING_VERIFY_LEFT` (Medium).
- Entry with only the first word zeroed (seq 0, rest erased): its CRC is 0xFFFFFFFF, so
  it is a *valid* entry with sequence 0 -> `SEQUENCE_ZERO_WRAPS`.

## Acceptance cases

Every state value, CRC mismatch, erased sectors, short input (0, 31, 32, 4095, 4096,
8191), sequence edge values (0, 1, 0xFFFFFFF0, u32::MAX - 1, u32::MAX), slot modulo math
(hand-derived), rollback rewrites, every finding code, layout cross-check, proptest
never-panics and invariants, fuzz target.

## Validation status

NOT_RUN.
