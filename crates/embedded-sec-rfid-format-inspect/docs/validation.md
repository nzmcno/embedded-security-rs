# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example inventory_record
cd fuzz && cargo +nightly fuzz run parse_ats -- -max_total_time=600
cd fuzz && cargo +nightly fuzz run assess -- -max_total_time=600
```

## Hardware validation plan

No hardware is needed for the library. End-to-end validation on ESP32-S3
requires an external ISO/IEC 14443 Type A reader front end and the owner's own
test cards; record ATQA/SAK/UID/ATS byte order as reported by the reader and
compare with `Atqa::from_u16` / `from_wire`. Measure code size and stack use
of `assess` with `Findings<16>`. Never use third-party cards.

## Authored tests

- Unit: `src/atqa_sak.rs` (UID size codes, wire order, anti-collision bit
  count, RFU bits, SAK bits), `src/uid.rs` (lengths 0..11, kinds, final-level
  byte, redaction, BCC hand-derived, from_slice, assembly for 1/2/3 levels,
  missing CT, counts 0/4), `src/ats.rs` (FSC table boundaries, full ATS,
  TL-only defaults, historical/trailing, malformed, TA1 rates, FWT/SFGT
  hand-derived, TC1 RFU), `src/family.rs` (every SAK mapping, legacy flag),
  `src/assess.rs` (sink capacity, empty observation, redacting Debug,
  heuristic flags).
- Integration: `tests/assess.rs` (each finding family, clean Type 2 and
  layer-4 cases, no UID leakage), `tests/robustness.rs` (proptest: ATS TL
  accounting, UID length acceptance, cascade assembly length, assess never
  panics).
- Fuzz: `fuzz/fuzz_targets/parse_ats.rs`, `fuzz/fuzz_targets/assess.rs`.

## Static review (independent)

- Reviewer: reviewer-11. Date: 2026-12-19. Method: reading only; nothing was
  compiled, formatted, tested or executed. Validation stays **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, plus
  `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`, `SECURITY.md`.
  Compile-level items: imports, module/function name sharing (`mod assess` +
  `fn assess`, distinct namespaces), `const fn` bodies (array destructuring,
  `matches!`), `[None; N]` / `[CascadeLevel::new(..); 4]` (Copy satisfied),
  let-else with `mut` binding in `parse_ats`, `<[u8]>::len` path, derives
  required by tests, lifetimes of `TypeAObservation` borrows in tests/fuzz,
  `#[non_exhaustive]` structs built via `new()` then field assignment, proptest
  strategies (`option::of`, `as_deref`), ignored doc tests. No unchecked
  input-derived indexing or arithmetic in library paths.
- Hand re-derivations: BCC values (9F, 04, D4), FWT/SFGT µs (302, 4833,
  4 949 031, 604), FSC table, ATQA bit fields (`0x0344`, `0x1024`, `0x00C0`),
  TA1 rates, every expected finding set/count in `tests/assess.rs`.
- Scope check (cloning / emulation / key recovery / attack details): none
  found. The crate only decodes caller-supplied ATQA/SAK/UID/BCC/ATS metadata;
  the legacy-crypto item is a posture advisory that names no algorithm
  weakness, key, command or procedure. `CascadeLevel::computed_bcc` and
  `uid_from_cascade_levels` are verification/interpretation of received data,
  not frame generation.
- Fixes: none needed.
- Open: (1) `FamilyHint::MifarePlusSl2` is not flagged by
  `relies_on_legacy_proprietary_crypto`; reviewer recollection is that SL2
  is a migration level whose data exchange may still rely on the legacy
  cipher. Unverified; confirm against vendor documentation (policy decision,
  not changed).
  (2) Existing design open questions (UID first-byte table, FSCI 9..=12,
  SAK 0x19/0x10/0x11) remain unverified against licensed texts.
- Compile confidence (estimate, not a compilation result): high.
