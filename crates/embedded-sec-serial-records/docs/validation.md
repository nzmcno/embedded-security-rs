# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features cobs --target riscv32imc-unknown-none-elf
cargo +esp build --features cobs --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example uart_log
cd fuzz && cargo +nightly fuzz run line_framer -- -max_total_time=300
cd fuzz && cargo +nightly fuzz run frame_decoders -- -max_total_time=300
```

Also confirm that `cobs` 0.4.x with `default-features = false` builds at Rust 1.81 (it
declares no `rust-version`; `thiserror` 2.0.x declares 1.61–1.77 depending on patch release).

## Hardware validation plan

1. ESP32-S3 UART RX wired to a lab target's console TX (common ground, matching voltage
   levels); adapter (outside this crate) delivers DMA/interrupt chunks with a monotonic ms clock.
2. Verify record boundaries at 115200 and 921600 baud with chunk sizes from 1 to 128 bytes.
3. Deliberately misconfigure the baud rate and record `garbage_permille` to calibrate the
   heuristic threshold; record results, not captures.
4. Measure stack/RAM for `LineFramer<256>` and `SlipDecoder<512>` (estimates: N + ~200 / N + ~64 bytes).

## Authored tests

- Unit tests: `line.rs` (all delimiters, CR/LF across chunks, truncate/split at N-1/N/N+1,
  poll contract, flush, sequence/timestamps, UTF-8 flag, redaction across split, redacting
  `Debug`), `redact.rs`, `diag.rs`, `slip.rs`, `cobs_stream.rs` (hand-derived vectors), `error.rs`.
- `tests/line_framing.rs`: every two-way split of a synthetic boot log gives identical records,
  byte-by-byte feeding, truncation never leaks discarded secret bytes, baud heuristic on/off,
  traffic monitor.
- `tests/frame_decoders.rs`: SLIP chunk invariance and error recovery; COBS chunk invariance
  (feature `cobs`).
- `tests/properties.rs` (proptest): chunk invariance for random streams/delimiters/policies with
  redaction, SLIP chunk invariance, redaction only writes mask bytes.
- Fuzz: `fuzz/fuzz_targets/line_framer.rs`, `fuzz/fuzz_targets/frame_decoders.rs`.

## Static review (independent)

Reviewer: reviewer-16. Date: 2026-12-19. Method: reading only; nothing was compiled or run
(Validation stays NOT_RUN). The compile assessment is an estimate, not a result.

Checked:

- Every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, README, `docs/`,
  notices: imports, `dep:cobs` feature, derives, borrows (records/frames borrowed from the
  decoder and returned from inside the `poll` loop; disjoint-field borrows in
  `TrafficMonitor::observe`), HRTB callback in `LineFramer::feed`, `#[non_exhaustive]` wildcard
  arms in integration tests, MSRV 1.81 APIs.
- `cobs` 0.4.0 API against docs.rs source (`src/dec.rs`, `src/lib.rs`, `Cargo.toml.orig`, fetched
  2026-12-19): `DecoderState::{Idle, Grab(u8), GrabChain(u8)}` (derives only `Debug`), `pub fn
  feed(&mut self, data: u8) -> Result<DecodeResult, DecodeError>`, `DecodeResult::{NoData,
  DataStart, DataComplete, DataContinue(u8)}` (not `#[non_exhaustive]`, derives only `Debug`, so
  the wrapper's pattern match is exhaustive and needs no `PartialEq`). `feed` resets to `Idle` on
  `DataComplete` and on `InvalidFrame`; `Idle` + 0x00 returns `NoData`. The crate is
  unconditionally `#![no_std]`; default feature is `std`, so `default-features = false` keeps it
  no_std (transitive `thiserror` 2 with `default-features = false`). crates.io lists 0.4.0 as the
  only 0.4.x release; 0.5.0/0.5.1 declare Rust 1.86/1.87.
- RFC 1055 constants: END 0xC0, ESC 0xDB, ESC_END 0xDC, ESC_ESC 0xDD.
- Hand-recomputed: every COBS vector against the `cobs` 0.4.0 state transitions (incl. 0xFF
  block, invalid frame, overflow, unsynced/empty), SLIP escape/abort/overflow vectors, line
  framer delimiter/split/truncate vectors, redaction outputs, diagnostics (166, 750, 900
  permille; 168 discarded), traffic monitor gaps/windows (42, 1900, 4).

Fixes made: none (no definite error found).

Open issues (non-blocking):

- `thiserror` 2 in no_std mode relies on `core::error::Error` (Rust 1.81), which matches the
  package MSRV; confirm in the validation phase together with `cobs` 0.4.0 at 1.81.

Compile confidence (estimate): high.
