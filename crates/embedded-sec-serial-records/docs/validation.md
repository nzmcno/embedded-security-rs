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
