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

## Static review (independent)

- Reviewer: reviewer-03. Date: 2026-12-19. Static reading only; nothing compiled or run. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, README, docs, THIRD_PARTY_NOTICES; imports, derives needed by tests (`Debug`/`PartialEq` on `Deviation`, `Error`, `DeviationKey`), borrows in `report` (dedup iterator vs. `self.stats`, disjoint fields) and `observe_host`/`check_missing` (baseline slices copied out of `self` before `&mut self` calls), `[None; H]` / `[None; D]` / `[None; M]` Copy requirements, non-exhaustive enum construction in integration tests (allowed: only enum-level `#[non_exhaustive]`), hand-derived expectations (suppression 999/1000 ms, HostMissing at 5_000 / 11_000, rate limit 3rd host, dedup eviction fail-open), proptest strategy cloning (`Map: Clone` when the source strategy is `Clone`, checked in proptest 1.12 source).
- `const fn` builders (`with_new_host_rate`, `with_host_missing_timeout`, `with_suppression_window`, taking `mut self` and assigning a field): kept `const`. Mutable bindings and assignment (including field assignment to a local / by-value parameter) have been allowed in `const fn` since Rust 1.33 (`const_let`); 1.83's `const_mut_refs` concerns `&mut` references, which these bodies do not create. The overwritten fields (`Option<NewHostRate>`, `u64`) have no drop glue, so E0493 does not apply.
- Fixes: none required.
- Open: README size estimate for `Deviations<M>` (`56 × M + 16`) is approximate; the largest variant (`HostMissing`) may round to 64 bytes on 64-bit hosts.

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- README "Resource use" and `docs/design.md` "Resource limits": `Deviations<M>` is now stated as an
  unmeasured range (`56 × M + 16` to `64 × M + 24` bytes) with a pointer-width / layout note and a
  pointer to measure `size_of` on the target. Resolves the open item above. No code change.
