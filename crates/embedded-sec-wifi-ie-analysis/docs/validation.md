# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cd crates/embedded-sec-wifi-ie-analysis
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features   # MSRV check
cargo run --example validate_region
cd fuzz && cargo +nightly fuzz run validate_ies -- -max_total_time=300
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record `.text`/`.rodata` contribution and `size_of::<Report<16>>()`.
2. On an ESP32-S3 in promiscuous receive mode (authorized lab network only), pass Beacon IE regions to `validate_with` from the receive path; measure worst-case cycles for a 2304-octet body and stack high-water mark.
3. Confirm no findings on known-good synthetic beacons transmitted by a lab AP under the operator's control.

## Authored tests

- `src/element_id.rs`: round trip of all 256 IDs / ext IDs, named values, singleton classification, length rules, Display.
- `src/elements.rs`: empty input, zero-length element, offsets, dangling octet, length past end, 255-octet body, element limit at 0 / max-1 / max, extension and vendor accessors, OUI Display, redacting Debug, size_hint bound.
- `src/validate.rs`: clean region, missing mandatory (and disabling it), SSID 32/33, hidden SSID, DSSS channel 0/1/14/15/255, wrong DSSS length, duplicate singleton vs repeatable vendor, duplicate ext singleton vs unknown ext, missing extension ID, advisory ordering (and disabling it), unknown IDs, truncation, budget exhaustion at limit and limit-1, report capacity overflow (N=2, N=0), streaming sink, Display.
- `tests/validation.rs`: synthetic beacon walk, vendor/extension details, truncation at every cut point, iterator error values, budget 256 vs 257, HT/VHT fixed lengths, Display.
- `tests/properties.rs` (proptest): iterator never panics and stays in bounds, validation counters consistent and equal between `validate` and `validate_with`, well-formed regions always complete.
- `fuzz/fuzz_targets/validate_ies.rs`: no panic, offset/coverage invariants, finding-count invariant.

## Static review (independent)

- Reviewer: reviewer-04. Date: 2026-12-19. Method: reading only. Nothing was compiled or run, and Validation stays **NOT_RUN**.
- Files read: every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`.
- What was checked:
  - Imports, paths, types and trait bounds: the derives on `Report<N>`, `Finding` and `Summary`, `[Finding::PLACEHOLDER; N]`, and `Display` on `ElementId`/`ExtElementId` used in `Error`.
  - Borrows: the `validate` closure borrowing `report`, and `iter.by_ref()` followed by `iter.offset()`.
  - API availability at the 1.81 MSRV: `first_chunk` (1.77), `div_ceil` (1.73) and let-else.
  - Integration tests and the fuzz target use only the public API. Setting fields on the `#[non_exhaustive]` `ValidationConfig` from outside the crate is allowed.
  - Doc examples are `ignore`. The proptest features (`default-features = false, features = ["std"]`) work: `collection::vec` does not need `bit-set`, according to the local registry source for 1.12.0.
  - No input-reachable indexing. All arithmetic on input is saturating.
  - Every test expectation was recomputed by hand: the 57-octet synthetic beacon, the element offsets 0/6/12/15/21/43/52/57, truncation cut points, the 256/257 budget, the 32/33 SSID cases and Display strings.
  - Length rules (HT Cap 26, HT Op 22, VHT Cap 12, VHT Op 5, BSS Load 5, TIM 4..254) and the Beacon order ranks match IEEE 802.11-2020 as recalled. They have not been re-checked against the purchased text.
- Fixes made:
  - `src/validate.rs` (DSSS channel check): `*channel < min || *channel > max` is now `!(min..=max).contains(channel)`. Behaviour is the same. This avoids clippy `manual_range_contains`, which would fail `clippy -D warnings`.
  - `src/lib.rs` crate docs: the link to `validate` is now `fn@validate`. The private module `validate` and the function `validate` share a name, so rustdoc would report an ambiguous link.
- Open issues: none blocking. Some lines in `tests/validation.rs:93` and `src/validate.rs:330` are probably wider than rustfmt's 100 columns. That only affects formatting.

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed;
  `rustfmt --check` not run either).
- Wrapped the >100-column lines reported by reviewer-04: `src/validate.rs` (`finding_from_error`,
  `TruncatedHeader` arm now a block) and `tests/validation.rs` (truncation test: expected
  `bytes_walked` bound to a local first). Same behaviour.
