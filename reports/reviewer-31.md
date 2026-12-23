# reviewer-31 — independent static review (wave 6)

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts
were run; no state-changing git commands. Every "compiles" judgement is an **estimate**, not a
compilation result. ESP-IDF v6.1.1 files were downloaded to a scratch directory and only read.

Assigned crate: `embedded-sec-otadata-inspect`.

## embedded-sec-otadata-inspect

Read: `Cargo.toml`, all of `src/`, `tests/`, `examples/`, `fuzz/`, `README.md`, `docs/`,
`THIRD_PARTY_NOTICES.md`, `CHANGELOG.md`, `AGENTS.md`, `specifications/otadata-inspect.md`,
`reports/agent-31.md`.

### Definite compile errors: 0. Definite logic errors: 0

### Documentation errors fixed: 5

| File (item) | Issue | Fix |
|---|---|---|
| `src/state.rs` (`OtaImageState` table) | `VALID` described only as "the app confirmed it works". `set_actual_ota_seq` also writes `VALID` to entry 0, before the app starts and without any confirmation. | Second origin added. |
| `src/boot.rs` (`BootPrediction::initial_rewrite`) | Stated condition (no factory, no CRC-valid sequence) also covers two corrupt entries with acceptable states, for which the code correctly returns `false`. | `NoSelectableEntry` condition and the time of the write added. |
| `src/boot.rs` (`BootTarget::ota_slot`, `BootPrediction`), `README.md` | "Slot tried first" is wrong if the slot has no partition: the bootloader skips it (`part.size == 0`). | Stated, with a pointer to `AppLayout::partition_for_target`, whose `None` cases are now documented. |
| `tests/assess.rs` (`slot_out_of_range`) | Comment called a count above 16 impossible. The bootloader counts duplicates and `esp_partition_table_verify` does not reject them. | Comment corrected; assertions unchanged. |
| `specifications/otadata-inspect.md` (bootloader selection) | Entry 0 was said to be written "after a successful boot". It is written after loading, before starting the app. | Corrected. |

Added: unit test `lone_high_slot_is_unreachable` in `src/layout.rs` (only `ota_5` present, count
1, so nothing is reachable). `CHANGELOG.md` and `docs/validation.md` updated.

### Points named by the coordinator

- **Layout and default slot**: `bs->ota[subtype & 0x0F]` is overwritten per table entry (last one
  wins, as `rfind` does) while `app_count` counts every one; `index_to_partition` needs
  `index < 16 && index < app_count`; a missing slot has size 0 and is skipped. For the default
  case both start indexes (0 and factory) end in an ascending scan below `app_count`, so "lowest
  present slot below the count" is right. Factory duplicates: last one wins, also matched.
- **Rollback states**: enabled: PENDING_VERIFY becomes ABORTED on both entries before selection,
  without a CRC check; only the selected NEW entry becomes PENDING_VERIFY. Disabled: no rewrite,
  both are bootable. INVALID and ABORTED are rejected in both builds. UNDEFINED and unknown values
  are accepted. `esp_ota_set_boot_partition` writes NEW or UNDEFINED depending on the option.
  The findings describe this correctly.
- **CRC**: all 32 register steps recomputed by hand, plus the complements for sequences 0 to 4;
  all correct. Fixture bytes in `tests/common/mod.rs` match them.
- **`FindingList`**: upper bound 21 (2 x 6 + 9), capacity 24. Overflow is counted and visible via
  `dropped()`, and asserted to be 0 in property tests and the fuzz target.
- **Author's three compile concerns**: no problem found. The rest pattern yields `[u8; 20]`
  (32 - 12) by copy, which is allowed in a `const fn`. Const methods coerce to
  `fn(&SelectEntry) -> bool`. `prop_oneof!` builds a `TupleUnion` of differently typed strategies
  with one `Value` type; macro, `RangeInclusive` strategy and `[A; N]: Arbitrary` were read in the
  local proptest 1.12.0 source.

### Other checks

- MSRV 1.81: `split_at_checked` (1.80), `first_chunk` / `split_first_chunk` (1.77),
  `is_some_and` (1.70), `core::error::Error` (1.81).
- No input-reachable panic found: reads through checked splits, constant loops, saturating
  counters, shift by at most 15, remainder by a non-zero count.
- Expected values in `tests/boot.rs` and `tests/assess.rs` traced one by one; tests use only
  public API; every finding code is covered.

### Open

- An erased partition with a layout whose only OTA app is unreachable is predicted as `FirstOta`;
  only `OTA_COUNT_MISMATCH` hints that nothing boots. A dedicated finding would be a design change.
- With all 16 OTA slots and a test app, `esp_ota_get_app_partition_count` hits its own assertion
  (subtype 0x20 follows `ota_15`); `contiguous_ota_count` returns 16. Not documented in the API.
- Specification "Writers" omits that `esp_ota_begin` with rollback enabled can erase the inactive
  entry's sector, and that the mark-valid / mark-invalid calls work without the rollback option.
  Incomplete, not contradictory; left as is.
- Behaviour of decrypted dumps, anti-rollback builds and other ESP-IDF releases not verified.
- `libfuzzer-sys` and `proptest` licenses remain UNVERIFIED at exact versions.

Compile confidence (estimate): **high**.
