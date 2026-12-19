# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --features embedded-can
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features embedded-can --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example bus_stats
```

Also check: `cargo +1.81 check --all-features` (MSRV) and `size_of::<CanObserver<'static, 64>>()`
against the README estimate.

## Hardware validation plan

EXTERNAL_HARDWARE: an ESP32-S3 board, a 3.3 V CAN transceiver (wiring, termination and bus
ground verified per board) and a bench bus with a synthetic traffic generator owned by the
tester. Configure TWAI in listen-only mode (adapter package, not this crate). Compare
`bus_load_permille` with a reference analyser at 125/250/500 kbit/s. Measure per-frame time of
`observe_frame` for N = 64 at full classic CAN frame rate (about 8 000 frames/s at 1 Mbit/s,
estimate). CAN FD paths need a controller other than TWAI.

## Authored tests

- Unit: ID bounds and display, DLC table (all 16 codes, classic and FD), FNV-1a published
  vector, frame constructors, hand-derived bit lengths (47/55, 111/135, 131/160, FD 30+549,
  163+549, 62) and durations (270 000 ns, 334 500 ns), interval/period/DLC/payload statistics,
  strict tolerance boundary, non-monotonic handling, error thresholds (127/128, 255/256),
  observer table exhaustion with N = 0, bus-load preconditions, state transitions, adapter
  conversions with a mock `embedded_can::Frame`.
- Integration: `tests/observer.rs` end-to-end scenarios, `tests/proptest_no_panic.rs`.

## Static review (independent)

Reviewer: reviewer-08. Date: 2026-12-19. Method: read-only static review; nothing was compiled
or run. Validation remains **NOT_RUN**.

Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, README, docs and notices. This
covered imports, const-fn bodies (struct update `..self` on `Copy` types, `[None; N]` with
`Option<IdStats>: Copy`), the `if let … get_mut … else if let … get_mut` borrow pattern in
`observe_frame` (accepted by NLL), lifetime variance in `Default for CanObserver<'_, N>`, and the
`dep:` feature syntax. Integration tests use only the public API. Also checked: no panics on input,
and every hand-derived expected value, recomputed (bit lengths 47/55, 111/135, 131/160, FD 30+549,
163+549, 62, 30+293; durations 270 000 ns and 334 500 ns; mean 9 966 µs; 270 ‰ load; strict
period tolerance; error-burst windows; FNV-1a("a") = 0xE40C292C; ID display formatting).

`embedded-can` 0.4.1 adapter, checked against docs.rs (`embedded_can` 0.4.1 `Frame` trait page and
the `lib.rs`/`id.rs` source views):
- `trait Frame: Sized` requires `new(impl Into<Id>, &[u8]) -> Option<Self>`,
  `new_remote(impl Into<Id>, usize) -> Option<Self>`, `is_extended`, `is_remote_frame`, `id() -> Id`,
  `dlc() -> usize` and `data() -> &[u8]`. `is_standard`/`is_data_frame` are provided. The mock
  `MockFrame` implements all seven required methods with matching signatures.
- `Id::{Standard(StandardId), Extended(ExtendedId)}` is `Copy`. `StandardId::as_raw(&self) -> u16`,
  `ExtendedId::as_raw(&self) -> u32`, and `From<StandardId>`/`From<ExtendedId> for Id` exist.
- `ErrorKind` is `#[non_exhaustive]` with `Overrun, Bit, Stuff, Crc, Form, Acknowledge, Other`.
  The adapter's wildcard arm is required and present.
No mismatches found.

Fixes made: none (no definite errors found).

Open issues (not definite errors):
- `embedded-can` 0.4.1 and `nb` 1.x are assumed to build on Rust 1.81. Their `rust-version` was not
  inspected locally; check with `cargo +1.81 check --features embedded-can`.
- The README size estimates (`IdStats` ≈ 88–96 B, `Findings` ≈ 8×32 B) are unmeasured.

Confidence that it compiles (reviewer estimate, not a compilation result): high (with and
without the `embedded-can` feature).

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Documentation only; no source or test change.

- reviewer-08 open item "`embedded-can` 0.4.1 / `nb` 1.x `rust-version` not inspected": checked
  against the crates.io API (`/api/v1/crates/embedded-can/versions`, `/api/v1/crates/nb/versions`,
  field `rust_version`). `embedded-can` 0.4.0/0.4.1: none declared (edition 2018). `nb` 1.0.0: none
  declared; `nb` 1.1.0: `1.60` (edition 2018). Nothing in the allowed ranges declares more than 1.81, so
  no tighter pin is needed. Recorded in README ("Dependency MSRV note"), `docs/design.md` and
  `THIRD_PARTY_NOTICES.md`.
- Still to run: `cargo +1.81 check --features embedded-can` (a declared floor is not a build result).
