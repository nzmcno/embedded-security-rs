# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example session_budget
cargo +1.81 check --no-default-features
```

## Hardware validation plan
- Measure `size_of` of each type on xtensa-esp32s3 and compare with README estimates.
- Use `WorkMeter` inside a real Wi-Fi frame analysis loop and measure the per-step overhead.
- Share a `CounterRegistry` between a radio callback and a task via a critical-section mutex; check latency.

## Authored tests
- Unit tests in every module: boundaries (0, 1, max), failed operations leave state unchanged, saturation, sub-budget chains, deadline boundaries and backwards clocks, registry name validation/duplicates/capacity/foreign ids/snapshot text, token bucket refill/partial progress/caps/huge time jumps/backwards clock/retry estimate/limits.
- `tests/api.rs`: nested session phases through the `Account` trait, `Exhausted` → `Error` conversion, deadline + meter loop bound, registry + gauge snapshot, token bucket over simulated time.
- `tests/properties.rs` (proptest): budget invariants under random consume/release, sub-budget charges parent exactly, meter fuel conservation, bucket never above capacity for arbitrary (non-monotonic) times, counter/gauge saturation.
- No fuzz target (no byte parsing).
