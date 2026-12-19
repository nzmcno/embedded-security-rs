# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo doc --no-deps
cargo run --example allowlist
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features
```

## Assumptions to confirm

- `const fn` builder methods taking `mut self` and assigning fields compile on 1.81 (no `&mut` in const context is used).
- RAM estimates in the README (`16 × H + 48 × D + ~120` bytes).

## Hardware validation plan

Instantiate `BaselineMonitor<'static, 32, 64>` in a `static` on ESP32-S3, feed host/service/protocol observations derived from received frames on an authorized test network, measure `.bss` and per-observation latency.

## Authored tests

- Unit: `types.rs` (MAC formatting, host matching truth table), `baseline.rs` (membership, builder), `deviation.rs` (buffer drops, zero capacity, keys ignore timestamps), `monitor.rs` (dedup eviction fail-open, D = 0), `error.rs` (Display).
- Integration `tests/baseline.rs`: known observations silent, each deviation kind, known MAC with unexpected IP, suppression boundaries (999 / 1000 ms), window 0, HostMissing timing/once-per-window/cleared by sighting, timeout 0, new-host rate (limit+1, repeat not counted, window reset), output buffer drops, H capacity exact/exceeded, zero rate window, IPv6 host; proptest arbitrary observations never panic and `len + dropped == reported`.
