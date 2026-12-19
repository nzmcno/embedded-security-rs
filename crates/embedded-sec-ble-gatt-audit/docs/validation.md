# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_metadata
```

## Hardware validation plan

None required for correctness (pure policy logic). Measure
`size_of::<Finding>()` and stack use of `audit` on `xtensa-esp32s3-none-elf`.
Cross-check results against metadata of an own test peripheral whose GATT
server definition (and therefore its permissions) is known.

## Authored tests

- `src/model.rs`: Base UUID matching and Display, property bits, requirement builders.
- `src/audit.rs`: compliant sensitive, unencrypted High, unauthenticated Medium, WWR/signed/broadcast, key size below policy / invalid 6 and 17 / non-sensitive Low, key size unspecified, authentication without encryption, review service + unencrypted write option, authorization policy, capacity (N=1, N=0) and summary, empty inputs, Display.
- `tests/public_api.rs`: 16-bit policy vs 128-bit metadata, full scenario, defaults without lists, buffer reuse.
- `tests/proptest_never_panics.rs`: arbitrary metadata and policy; summary consistency.

No fuzz target: the crate parses no bytes.

## Static review (independent)

- Reviewer: reviewer-02. Date: 2026-12-19. Method: reading only; nothing compiled or executed (Validation remains NOT_RUN).
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`; the `audit` closure capturing `sink` mutably and being passed as `&mut impl FnMut` and then called directly (accepted); calling `emit(..)` through a `&mut impl FnMut` parameter; `&[]` promotion in `const fn Policy::new`; field assignment on the `#[non_exhaustive]` `Policy` from integration/property tests (allowed; only struct-literal construction is blocked); `Uuid` Base-UUID expansion and Display grouping; hand re-derivation of every unit/integration test expectation (finding order, counts, severities, `emitted`/`dropped`), lib.rs doc-test (3 findings, max High); proptest 8-tuple and `Range<u128>` strategies exist in proptest 1.12.
- Fixes made: none (no definite errors found).
- Open issues: none blocking.
