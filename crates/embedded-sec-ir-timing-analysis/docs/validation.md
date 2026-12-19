# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example analyze_capture
cd fuzz && cargo +nightly fuzz run analyze_train -- -max_total_time=300
```

## Hardware validation plan

1. ESP32-S3 + demodulating receiver (e.g. a 38 kHz TSOP-style module) on a GPIO routed to the
   RMT RX channel; adapter (outside this crate) converts RMT items to `(level, µs)` and inverts
   the active-low output.
2. Capture remotes the operator owns for NEC, RC-5 and SIRC; compare `identify` results with
   the remote's documentation. Do not commit captures; record only summary numbers.
3. Measure stack use of `analyze::<8>` and `identify` (expected < 1 KiB, unmeasured).
4. Characterise receiver mark stretching; tune `Tolerance` and the glitch threshold.

## Authored tests

- Unit tests in every module (`src/**`): views, deglitch, tolerance boundaries, statistics,
  clustering capacity and unit fit, frame segmentation, each decoder, identification caps.
- `tests/protocols.rs`: SB-Projects example values for NEC (0x59/0x16), RC-5 (5/0x35) and
  SIRC (1/19) as literal hand-derived layouts; jitter, broken pulse index, failed NEC
  command check, extended NEC, glitch merge, cross-rejection, whole-capture segmentation.
- `tests/analysis.rs`: capture summary, unit estimate, glitch exclusion, capacity, extremes.
- `tests/properties.rs` (proptest): never panics on arbitrary trains/configs; NEC/RC-5/SIRC
  round trips of test layouts under ±15 % jitter.
- `fuzz/fuzz_targets/analyze_train.rs`.

## Static review (independent)

Reviewer: reviewer-16. Date: 2026-12-19. Method: reading only; nothing was compiled or run
(Validation stays NOT_RUN). The compile assessment is an estimate, not a result.

Checked:

- Every file in `src/`, `tests/` (incl. `tests/common/mod.rs`), `examples/`, `fuzz/`, plus
  `Cargo.toml`, README, `docs/`, notices: imports/paths, the `frames`/`cluster` module-vs-function
  namespaces, derives required by containing types and tests (`Clusters<N>` / `TrainAnalysis<C>`
  over arrays, `Deglitch` `Clone` used by `identify`), const fns, borrows in `Reader`/`Deglitch`,
  `#[non_exhaustive]` wildcard arms in integration tests and the example, MSRV 1.81 APIs
  (let-else, `is_some_and`, `abs_diff`, `core::error::Error`).
- Panic paths: all indexing via `get`/`get_mut`; counters saturating or bounded (RC-5 half-bit
  index ≤ 28, SIRC bits ≤ 20); u64 arithmetic in tolerance/unit estimate.
- Timing constants against the SB-Projects pages (fetched 2026-12-19): NEC 9 ms / 4.5 ms leader,
  2.25 ms repeat space, 560 µs burst, 1.125 / 2.25 ms bit periods, LSB first, address, ~address,
  command, ~command (crate uses 562.5 µs rounded to 563 / 1688 µs; inside tolerance, documented);
  RC-5 1.778 ms bit / 889 µs half bit, 14 bits MSB first (S1, S2, toggle, 5 address, 6 command),
  0 = burst in first half, RC-5X S2 = inverted command bit 6; SIRC 2.4 ms start, 0.6 ms space,
  1.2 / 0.6 ms marks, LSB first, 7 command then 5 / 8 / 5+8 bits. Example values confirmed on the
  pages: NEC $59/$16, RC-5 address $05 command $35, SIRC address 1 command 19.
- No transmit/encode/replay API in the public library (layout helpers exist only in
  `tests/common/mod.rs` as test fixtures).
- Hand-recomputed: fixture literals `NEC_59_16`, `RC5_05_35`, `SIRC_01_19` and their layout
  functions; NEC max deviation 5 permille; +20 % NEC confidence (mean 195 permille -> 62);
  cluster unit estimates (600, 833, 889, NEC capture 561); statistics totals; frame indices;
  decoder error indices (11, 68, 0).

Fixes made: none (no definite error found).

Open issues (non-blocking):

- `Pulse`, `Frame`, `Cluster`, `Tolerance`, `Level` are not `#[non_exhaustive]`; acceptable for
  plain value types but a future field addition to `Pulse`/`Frame` would be breaking.
- RC-5: a final space with no following pulse is always treated as the trailing gap.
  (Resolved in followup-03, see below.)

Compile confidence (estimate): high.

## Follow-up (followup-03)

Validation: **NOT_RUN**. Date: 2026-12-19. Authoring only; nothing was compiled or executed.

- Resolved reviewer-16 open item "RC-5: a final space with no following pulse is always
  treated as the trailing gap". `rc5::decode` now requires a non-zero final space to last at
  least `rc5::MIN_TRAILING_GAP_US` (4 × 889 µs = 3556 µs), else `DecodeError::Truncated`;
  zero-length final spaces are ignored. Source for the order of magnitude: SB-Projects RC-5
  page (fetched 2026-12-19): message ~25 ms, repeated every 114 ms while a key is held
  (≈ 89 ms idle). The page states no explicit minimum pause; the threshold is a conservative
  crate choice above the longest in-frame space at ±50 % tolerance (2667 µs).
- New tests (not run): `src/protocol/rc5.rs` unit tests `min_trailing_gap_value`,
  `accepts_long_trailing_gap`, `trailing_gap_threshold_boundary` (min / min − 1),
  `short_final_space_is_truncated` (1, 889, 1778 µs), `zero_length_final_space_is_ignored`,
  `last_bit_zero_with_and_without_gap`; `tests/protocols.rs`
  `rc5_final_space_must_be_an_inter_frame_gap` (incl. `identify` → `Unknown` with
  `rc5: Truncated`), `rc5_last_bit_zero_layout_and_gap`; `tests/properties.rs`
  `rc5_round_trip_with_trailing_gap`.
- Hand derivation of the last-bit-0 fixture (command 0x34): the `EXAMPLE` tail runs
  `MM SS M` (bits 1, 0 = `MS`, `SM`) become `MM S M` (bits 0, 0 = `MS`, `MS`, final idle half
  dropped), so the 19-entry literal ends `…, D, D, D, H, H` with 26 visible half bits.
- Existing fixtures all end on a mark and are unaffected.
- Residual: the threshold is fixed; a custom `Tolerance` whose absolute floor exceeds 889 µs
  could make in-frame spaces longer than it (outside the documented design range).
