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
  string spans, 4000-byte string, data CRC failure, span-not-written stepping, key
  rules, unknown version, freeing/corrupt pages, Debug non-disclosure.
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
