# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features serde --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 build --no-default-features   # MSRV check of the library only
```

Note: `proptest` 1.12 declares `rust-version = "1.88"`; host tests therefore
need a newer toolchain than the library MSRV (1.81). Dev-dependencies do not
affect the library build.

## Hardware validation plan

Pure data crate; no hardware interaction. On ESP32-S3: build for
`xtensa-esp32s3-none-elf`, place `Inventory<64>` in a `static`, measure
`size_of::<ServiceRecord>()` and `size_of::<Inventory<64>>()` against the
estimates in the README, and time `observe`/`write_jsonl` for N = 64.

## Authored tests

- Unit: `error` (Display style), `text` (charset, length 0/1/max/max+1, >255
  capacity cap, truncation flag, redacted Debug), `record` (port 0, key order,
  ChangeSet, apply/compare semantics, saturating counter), `inventory`
  (insert/refresh/update/stale, capacity 0/2, ordering, scope mismatch,
  remove/expiry, queries), `diff` (empty, mixed, truncated output, times
  ignored), `export` (escaping incl. 0x00/0x7F/0xFF, exact JSON line, redaction
  boundaries v4 0/25/32/200 and v6 0/32/64/128/255, RFC 5952 text, sink error
  propagation).
- Integration (`tests/public_api.rs`): end-to-end observe/merge/query/export,
  hostile long banner, snapshot diff with IPv6, capacity exhaustion.
- Property (`tests/properties.rs`): arbitrary observation sequences keep order
  and time invariants; export is single-line ASCII; JSON strings never contain
  raw controls; `diff(x, x)` is identical.
