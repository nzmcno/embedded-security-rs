# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps
cargo run --example summarize
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
# MSRV (library only: the dev-dependency proptest 1.12 declares rust-version
# 1.88, so tests need a newer host toolchain than the library MSRV)
cargo +1.81 check --no-default-features
cargo +1.81 check --all-features --lib
# Fuzzing (nightly, from this package directory)
cargo +nightly fuzz run parse_blocks -- -max_total_time=600
```

Interoperability checks to perform later (host, synthetic data only):

- Open the output of `cargo run --example summarize` (after adding a file
  dump in a host-only harness) in Wireshark/`tshark -r` and `capinfos`.
- Parse synthetic pcapng files produced by `dumpcap`/`editcap` (big- and
  little-endian sections, multiple IDBs, NRB/ISB/DSB) and compare block
  counts and timestamps with `tshark -T fields -e frame.time_epoch`.

## Hardware validation plan

- ESP32-S3 (`xtensa-esp32s3-none-elf`), board to be determined: build a
  firmware that writes SHB/IDB/EPB for synthetic frames into a static
  buffer and streams them over USB Serial/JTAG or UART; verify on host with
  `tshark`.
- Measure `size_of::<StreamParser<8>>()`, stack high-water mark of
  `parse_next` and code size (`cargo size`/`nm`) with `opt-level = "s"`.
- Feed a recorded synthetic file through `StreamParser` in 1..64 octet
  chunks from a UART receive buffer; confirm identical results to the host.

## Authored tests

| Location | Covers |
|---|---|
| `src/error.rs` | Display strings for every variant |
| `src/endian.rs` | magic detection, both byte orders, `pad4` boundaries, TLV split, cursor bounds |
| `src/options.rs` | empty/endofopt/missing endofopt, unknown codes, endofopt length, data after endofopt, truncation, custom option minimum, count limit 0/n-1/n, big endian, Debug redaction |
| `src/nrb.rs` | end only, IPv4 names + options, EUI-48, unknown types, malformed records, limits, Debug redaction |
| `src/time.rs` | `if_tsresol` byte round trip for all 256 values, decimal/binary conversion, truncation, overflow, offsets (+/-, extremes) |
| `src/blocks.rs` | block type codes, secrets types, DSB non-retention + Debug, DSB overflow, SPB snaplen rules, IDB option length errors, BE `if_tsoffset`, unknown body redaction |
| `src/parser.rs` | `NeedMore` 8→12→28 progression, state unchanged on error, limits builders, zero-capacity table |
| `src/writer.rs` | SHB/IDB known-answer bytes (hand-derived), buffer boundaries (needed-1/needed), EPB padding 0/1/3/4/5, argument checks |
| `tests/roundtrip.rs` | writer→reader (ns, default µs, binary resolution), multi-IDB + ISB, full section with every block type in LE and BE, BE SHB known answer, section reset/byte-order switch, Debug redaction |
| `tests/malformed.rs` | missing SHB, bad magic, versions, section lengths, short SHB, bad trailing length, unaligned/short lengths, minimal 12-octet block, absurd length, `max_block_len` boundaries, truncation positions, undefined interfaces (EPB/ISB/SPB), captured length overflow, table capacity, option and NRB errors, DSB overflow, trailing garbage, wrong byte order, unknown blocks |
| `tests/streaming.rs` | byte-at-a-time and chunked feeding equals slice reader (LE/BE), `NeedMore(total)` values, multi-block buffers, repeatable errors |
| `tests/properties.rs` | proptest never-panic (slice, stream, after valid prefix, mutated valid blocks), writer/reader round trip |
| `fuzz/fuzz_targets/parse_blocks.rs` | libFuzzer: slice reader + incremental parser invariants |

## Static review (independent)

- Reviewer: reviewer-01. Date: 2026-12-19. Method: reading only; nothing was
  compiled, run or tested. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/` (incl. `tests/common/mod.rs`),
  `examples/`, `fuzz/`, `Cargo.toml`, `README.md`, `docs/`,
  `THIRD_PARTY_NOTICES.md`. Compile-level reading for re-exports, imports,
  lifetimes (`parse_*<'a>` tie output only to `body`; `Parsed<'b>` not tied
  to the parser), derives required by `Block`/`Parsed` (`NameRecords`,
  `Options`, `EnhancedPacket`, ... all `Clone + Copy + PartialEq + Eq` with
  manual `Debug`), const fns (`[InterfaceInfo::EMPTY; MAX_IF]`), slice
  APIs vs MSRV 1.81 (`first_chunk`/`split_first_chunk`/`split_last_chunk`
  1.77, `split_at_checked` 1.80), `#[non_exhaustive]` matches in tests (all
  have catch-all arms), proptest prelude items (`TestCaseError`,
  `prop::sample::Index`) against local proptest 1.12.0. Panic review: all
  input-derived offsets go through `get`/`checked_*`/chunk APIs. Recomputed
  by hand: SHB/IDB known-answer bytes (LE and BE), EPB padding lengths,
  timestamp conversions (decimal, binary, offsets), all malformed-input
  offsets and expected errors, `NeedMore` progressions, full-section lengths
  (DSB 44, custom block 24).
- Fixes made: (1) `tests/properties.rs`
  `never_panics_on_mutated_valid_blocks` built its SPB with original length
  200 and at most 63 data octets, so the "valid" SPB was always rejected
  (`PayloadExceedsBlock`) before any mutation; original length now equals
  the data length. (2) This file's MSRV command `cargo +1.81 test
  --all-features` cannot work because proptest 1.12 declares rust-version
  1.88; replaced by library-only `cargo +1.81 check` commands.
- Open issues: `THIRD_PARTY_NOTICES.md` does not list the transitive
  dependencies of the fuzz-only `libfuzzer-sys` (not in the local registry;
  not verified). No compile-level open questions.

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Documentation only.

- Resolves the reviewer-01 open item on fuzz-only transitive dependencies. `THIRD_PARTY_NOTICES.md`
  now has an "expected set" table for `libfuzzer-sys` 0.4.13: `arbitrary` 1.x (normal),
  `cc` (build, feature `parallel`) and the crates `cc` needs (`shlex`, `find-msvc-tools`), plus
  `jobserver`, `libc` (Unix), `getrandom` and `cfg-if` (Windows). `once_cell` applies only to older
  `cc` releases. SPDX and `rust_version` per version come from the crates.io API. All are
  MIT OR Apache-2.0.
- Still to run: `cd fuzz && cargo tree -e normal,build` to replace the expected set with the
  resolved one. Then inspect the LICENSE files at the resolved versions.
