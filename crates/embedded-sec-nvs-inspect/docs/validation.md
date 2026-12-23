# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test
cargo test --no-default-features
cargo clippy --all-targets -- -D warnings
cargo doc --no-deps
cargo +1.81 check
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inspect_nvs
cd fuzz && cargo +nightly fuzz run assess_partition -- -max_total_time=600
```

## Cross-checks against ESP-IDF tooling (host, synthetic data only)

1. Generate partitions with `nvs_partition_gen.py generate` from synthetic CSVs
   (primitives, strings, single- and multi-page blobs, both format versions) and confirm
   `summarize` matches the CSV and `assess` reports only `PlaintextEntries`.
2. Corrupt bytes (header CRC, entry CRC, data CRC, spans, bitmap) and compare with
   `nvs_tool.py --integrity-check` output.
3. Generate an encrypted partition (`nvs_partition_gen.py encrypt` with synthetic keys)
   and confirm `EntriesUnverifiable` with valid page headers.
4. Confirm `nvs_crc32` equals `zlib.crc32(data, 0xFFFFFFFF)` on random inputs.

## Hardware validation plan

On an ESP32-S3 with a synthetic NVS (no real credentials): read the NVS partition via
esp-hal flash APIs into a buffer, run `assess` with `[ItemRef::EMPTY; 256]`, measure
stack and run time for 6 and 64 pages, and compare `nvs_crc32` with the ROM
`esp_rom_crc32_le(0xFFFFFFFF, ..)`.

## Authored tests

- Unit (`src/`): byte helpers; CRC check value `0xCBF43926`, empty input, zero-run
  derivation, chaining, NVS vs ISO-HDLC difference; key decoding (terminated, padding,
  empty, unterminated, non-printable, 15/16-char limits, redaction, escaping); page
  constants, state/version/bitmap round trips, exact page length, erased page, bitmap
  bit order (hand-derived 0xD2/0xF3), Debug hides entry bytes; item type round trip for
  all 256 codes, widths, MAX_BLOB_SIZE, every consistency rule incl. page-boundary
  cases; partition length rules; finding list bounds, severities, redacted display;
  namespace set; policy builders; summary counters and slots; key-partition
  classification and truncation.
- Integration `tests/parse.rs`: truncation at every length 0..=8193, erased partition,
  header fields and byte layout, header CRC scope, bitmap 0xFA derivation, clean fixture
  items, all primitive widths, unverified entries, bitmap states, legacy blob and empty
  string spans, 4000-byte string, data CRC failure, span-not-written records, key
  rules, unknown version, freeing/corrupt pages, Debug non-disclosure, withheld entries.
- Integration `tests/assess.rs`: exact finding lists for every finding variant and
  posture (clean, erased, encrypted-like, flash-encrypted-like, no entries, plaintext
  CRC failures, Wi-Fi keys, disabled/caller rules, page states, version 1/unknown,
  reserved bytes, two active pages, no spare page, page and scratch limits, all entry
  issues, undefined namespace, duplicates incl. freeing pages, orphan/missing/size
  blobs, multi-page blob with 0x80 offset), value non-disclosure across Debug/Display,
  key redaction, key-partition posture.
- Integration `tests/summary.rs`: counts per namespace/type, undefined and unused
  namespaces, capacity overflow, unverified/inconsistent accounting, page bound, Debug.
- Property `tests/robustness.rs`: arbitrary bytes, mutated clean partition with random
  scratch sizes, random headers with valid CRC: no panic, bounded records, finding
  counts consistent.
- Fuzz `fuzz/fuzz_targets/assess_partition.rs`.

## Static review (independent)

- Reviewer: reviewer-27. Date: 2026-12-19. Static reading only; nothing compiled, formatted, tested or run. Validation remains **NOT_RUN**. Confidence statements are estimates, not compilation results.
- Checked: every file in `src/`, `tests/` (incl. `common/`), `examples/`, `fuzz/`, `Cargo.toml`, README, `docs/`, THIRD_PARTY_NOTICES.
  - Format against ESP-IDF v6.1.1 sources (read 2026-12-19): `private_include/nvs_constants.h` (page 4096, entry 32, 126 entries, bitmap at 32, data at 64, `NVS_VERSION` 0xFE, page states FFFFFFFF/FFFFFFFE/FFFFFFFC/FFFFFFF8/FFFFFFF0/0, entry states 3/2/0/1), `src/nvs_page.hpp` (header `mState u32, mSeqNumber u32, mVersion u8, mReserved[19], mCrc32 u32`), `src/nvs_page.cpp` (header CRC from `mSeqNumber` up to `mCrc32` = bytes 4..28 with seed 0xFFFFFFFF; UNINITIALIZED pages require a fully erased sector, no CRC check; only ACTIVE/FULL/FREEING load entries; `mVersion < NVS_VERSION` returns `ESP_ERR_NVS_NEW_VERSION_FOUND`), `src/nvs_types.hpp/.cpp` (item layout, `CHUNK_ANY` 0xFF, `VER_1_OFFSET` 0x80, item CRC over `nsIndex..crc32`, `key`, `data` chained, `checkHeaderConsistency` check order incl. FLOAT/DOUBLE as span-1 types and the blob-index maximum 127 x 125 x 32), `include/nvs.h` (type codes incl. `NVS_TYPE_FLOAT` 0x24, `NVS_TYPE_DOUBLE` 0x28), `include/nvs_handle.hpp` (`BLOB` 0x41, `BLOB_IDX` 0x48), `nvs_partition_tool/nvs_parser.py` (zlib `crc32(.., 0xFFFFFFFF)` for header 4..28, entry 0..4 + 8..32 and data; bitmap LSB-first 2-bit pairs), `esp_wifi/test_apps/wifi_nvs_config/nvs_data.csv` (the four built-in key names).
  - CRC semantics: `esp_rom_crc.h` documents that the ROM CRC functions apply `~` on entry and exit, i.e. `crc32_le(c, d) = ~update(~c, d)`; zlib's `crc32(d, v)` is the same function, so NVS's `esp_rom_crc32_le(0xFFFFFFFF, ..)` equals the host tool's `zlib.crc32(.., 0xFFFFFFFF)` (register 0, output inverted) and chaining holds. `crc32_le` implements exactly this. Re-derived by hand: `nvs_crc32([0x01]) = !0x77073096 = 0x88F8CF69`, `crc32_le(0, [0x00]) = 0xD202EF8D`.
  - Compile points: `builtin.iter().chain(policy.extra_rules.iter())` (`SensitiveKeyRule<'r>` holds only `&'r str`, so it is covariant; `&'static [Rule<'static>]` coerces to `&[Rule<'r>]`, `slice::Iter` item lifetimes unify); `is_some_and` uses (all on owned `Option`s except `summary.rs:180`, which is on `&Option<NamespaceSummary>` and compiles because `NamespaceSummary: Copy`); `const fn` builders on a by-value `Copy` self without drop glue; `&[]` promotion in `AuditPolicy::new`; `[None; N]` with `Option<Finding>`/`Option<NamespaceSummary>: Copy`; `split_at_checked` (1.80), `div_ceil` (1.73), `core::error::Error` (1.81); `TryFrom<&[u8]> for &[u8; N]`; NLL in `Summary::slot_mut`/`add`; integration tests use only re-exported items and construct non-exhaustive enum variants (allowed).
  - Panics/bounds: no indexing, `unwrap` or unchecked arithmetic on input in library code; all loops bounded (126 entries per page, `max_pages`, `scratch.len()`, chunk count <= 255).
  - Non-disclosure: no public field, accessor, `Debug` or `Display` carries value bytes, entry CRCs or payload CRCs; `entry_raw`/`payload` are `pub(crate)`; `Unverified` carries only a location; key redaction modes render as documented.
  - Every expected finding list in `tests/assess.rs`, the counts in `tests/summary.rs` and the layout assertions in `tests/parse.rs` and unit tests were re-derived by hand.
- Fixes made: none needed for compilation or test intent. Added unit test `crc::tests::single_byte_hand_derivations`; documented the extra cross-check cost factor (blob chunk count, rule matches) in `assess` docs, README and `docs/design.md`.
- Open issues listed by this review were resolved in the follow-up below.

## Follow-up (followup-05)

Date: 2026-12-23. Static editing only; nothing compiled or run. Validation remains **NOT_RUN**. Details: `../../reports/followup-05.md`.

- Entries claimed by an inconsistent header are withheld and counted (`docs/design.md`, "Withheld entries").
- `EmptyEntryNotErased` stays stricter than ESP-IDF; the difference is documented ("Deviations from ESP-IDF").
- `UnknownVersion` is reported independently of the page state.
- Float/double item types: first released in ESP-IDF v6.1 (nvs.h at the release tags, see THIRD_PARTY_NOTICES).
- Tests added (not run):
  - `tests/assess.rs`: crafted payload after an inconsistent header (with a positive control), every kind of claiming header, partly written span, run extension, hidden real items counted, claim clamped to its page, version vs. state, version ignored where ESP-IDF ignores it, strict empty-entry check.
  - `tests/parse.rs`: record sequence inside a claim, `Entries` Debug.
  - `tests/summary.rs`: withheld accounting.
  - `tests/robustness.rs`: property over arbitrary type, span and size of the claiming header.
  - Unit tests: claim size, `EntriesWithheld` text.
- Open: a value whose header is lost (CRC failure or marked erased) is still examined entry by entry; see README "Limitations".
