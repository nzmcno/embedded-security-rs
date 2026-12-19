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
cargo run --example observe
```

## Hardware validation plan

- Feed advertising reports from an ESP32-S3 receive-only scan of own test
  devices; confirm dedup and sub-type classification against a host tool.
- Measure `size_of::<Option<Entry>>()` and `size_of::<Inventory<64>>()` on
  `xtensa-esp32s3-none-elf`; measure `observe` worst-case time at N = 64/256.

## Authored tests

- `src/address.rs`: byte order, Display/Debug, sub-types for all top-bit values, random-part rule (static, RPA, NRPA, reserved, public), HCI mapping, private kinds.
- `src/inventory.rs`: insert/dedup, type-distinct keys, RSSI 127 ignored, name truncation/precedence, truncated UTF-8 prefix, reject when full, LRU eviction, private-first eviction and fallback, expiry boundary, N = 0, clock regression, remove/clear/kind counts, Debug redaction.
- `tests/public_api.rs`: HCI order round trip, capacity boundaries, RPA churn, saturation at extreme values, empty/shortened/complete names.
- `tests/proptest_never_panics.rs`: random sequences across all policies keep invariants.

## Static review (independent)

- Reviewer: reviewer-02. Date: 2026-12-19. Method: reading only; nothing compiled or executed (Validation remains NOT_RUN).
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md` (no fuzz target: no byte parser). Specifically the author's compile-risk notes:
  - `Inventory::observe`: the victim slot is obtained with a `match` instead of a closure returning a reborrow; the `if let Some(slot) = self.slots.iter_mut().find(..)` early-return path, `self.least_recent(..).or_else(|| self.least_recent(..))` (shared reborrows only, no outstanding borrow) and the field-disjoint `self.slots`/`self.stats` accesses are accepted by NLL.
  - `least_recent(pred: impl Fn(&Entry) -> bool)`: closures passed directly get their higher-ranked signature from the bound; inside, `|(_, e)| pred(*e)` derefs `&&Entry` to `&Entry`. OK.
  - `Inventory::iter(&self) -> impl Iterator<Item = &Entry> + '_`: elided lifetime in the RPIT binding is allowed and `'_` is captured explicitly; const param `N` is captured implicitly in edition 2021. OK.
  - `[const { None }; N]` needs inline const (stable 1.79) — within MSRV 1.81.
  - `const fn` builders assigning to fields of a by-value `self` (`Observation::with_rssi`/`with_name`) contain no drop glue. OK.
  - Hand re-derivation of all unit/integration test expectations (eviction victims, expiry boundary, RSSI 127 handling, UTF-8 truncation prefix length 31, kind counts), lib.rs doc-test, proptest 7-tuple and `[u8; 6]` strategies.
- Fixes made: none (no definite errors found).
- Open issues: none blocking. `README.md` size figures are estimates, as stated.
