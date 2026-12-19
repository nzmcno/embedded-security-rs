# Report agent-02

Capabilities: `wifi-channel-metrics`, `wifi-inventory` (both P0, decision CREATE).
Status: STATIC_REVIEWED. Validation: NOT_RUN (nothing compiled or executed).

## Research summary (2026-12-19)

- crates.io API queries: "wifi channel", "rssi", "wifi scan", "wifi analyzer",
  "wifi channel overlap", "channel congestion", "welford", "ieee80211",
  "access point inventory", "bssid", "mac address randomized", "heapless map".
- Closest candidate `radiochron` 0.6.0 (MIT OR Apache-2.0): Cargo.toml and
  `src/embedded.rs` read on GitHub `main`; `no_std` only with `alloc`,
  unconditional `serde`/`serde_json`, analysis features need `std`, Vec-based
  collector. No bounded per-channel statistics or keyed AP table identified.
- MAC crates (`macaddr`, `eui48`, `advmac`) are types only. Statistics crates
  (`embedded-stats-f32`, `welford`) are float-based and generic.
- Negative search results are not proof of absence.

## Dependency decision (wifi-inventory, feature `pseudonymize`)

- Local `hmac-0.13.0`: edition 2024, rust-version 1.85, `digest 0.11`;
  `sha2-0.11.x`: rust-version 1.85/1.88. Both exceed the repository MSRV 1.81.
- Pinned `hmac = "0.12"` (0.12.1: `digest ^0.10.3` with `mac`, per crates.io
  API) + `sha2 = "0.10"` (local 0.10.9, `digest 0.10.7`). `Mac` API verified in
  local `digest-0.10.7/src/mac.rs` (`new_from_slice` with `Self: KeyInit`,
  `update`, `finalize`, `CtOutput::into_bytes`).
- `zeroize = ">=1.6, <1.9"`: 1.9.x declares rust-version 1.85; 1.8.2 declares 1.60.

## Static self-review findings (fixed)

1. `tracker.rs` test expected RSSI -80 in bucket 1 of edges `[-90, -75, -60]`;
   correct bucket is 0. Fixed expectation and added comment.
2. `ApEntry::export` called a 9-argument constructor (clippy
   `too_many_arguments`); replaced by `ExportedAp::from_entry(&ApEntry, &policy)`.
3. `isqrt_u64` was `pub(crate)` but only used in `stats.rs`; made private.
4. `window.rs` filter closure used a `(&epoch, _)` reference pattern under a
   by-reference default binding mode (valid in edition 2021, rejected in 2024);
   rewritten with explicit dereferences.
5. Misleading comments in the window unit test and the integration survey test
   (congestion derivation) rewritten with correct hand derivations.
6. Checked every `unwrap`/`expect` is inside `#[cfg(test)]` modules or tests;
   library paths use `get`/`get_mut`, checked/saturating arithmetic and
   constant indices on fixed-size arrays only.
7. Checked MSRV-sensitive APIs: `is_some_and` (1.70), `div_ceil` (1.73),
   `abs_diff` (1.60), `array::from_fn` (1.63), let-else (1.65),
   `finish_non_exhaustive` (1.53), `core::error::Error` (1.81). No let-chains,
   no `isqrt` (1.84) — an integer bisection is used instead.
8. Checked `#[non_exhaustive]` structs used from integration tests are only
   built via constructors (`ApObservation::new`, `Observation::new`) and that
   external matches on non-exhaustive enums are not exhaustive-only.
9. Checked README/examples/tests use the actual names (`EvictLeastRecentlySeen`,
   `mean_centi`, `quietest`, `export_iter`, `ExportPolicy::minimal`).

## Deliberate deviations

- Variance uses exact integer moments in 128-bit arithmetic instead of Welford's
  recurrence: exact, drift-free and overflow-free for bounded integer samples
  (justified in the spec and `stats.rs`).
- No fuzz targets: neither package parses byte streams; property tests cover
  arbitrary inputs.

## Unresolved issues / assumptions

- Dev-dependency `proptest 1.12` declares rust-version 1.88 (> MSRV 1.81); tests
  need a newer host toolchain.
- Transitive crates of the `digest 0.10` generation (`generic-array`, `typenum`,
  `cpufeatures`, `block-buffer`) were not individually checked for MSRV/licence
  at resolved versions; `hmac 0.12.1` and `zeroize 1.8.2` licence files not
  inspected (metadata only) — marked UNVERIFIED in THIRD_PARTY_NOTICES.
- The `zeroize` upper-bound cap `<1.9` may conflict with other crates in a
  shared workspace that require 1.9.
- 5 GHz channel set is conservative (36–64, 100–144, 149–177); 32 and 68–96 are
  rejected. 6 GHz includes channel 2 (5935 MHz). IEEE clause/table numbers are
  cited by name and may differ by revision.
- RSSI/noise acceptance range `-127..=0` dBm is a design choice.
- Overlap/congestion is a heuristic (±4 channels, linear weights); usefulness
  not validated against real surveys.
- `i128`/`u128` arithmetic cost on Xtensa not measured.
- No HMAC-SHA256 known-answer test for the token construction (cannot compute
  without execution).
- `hmac 0.12` does not zeroize its internal state; only `PseudonymKey` bytes are
  zeroized.
