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
cargo run --example watch_segment
cd fuzz && cargo +nightly fuzz run analyze_message -- -max_total_time=600
```

## Hardware validation plan

Pure protocol code. On an ESP32-S3 board, measure stack use of
`analyze_segment::<16, 8>` with 255 options and full overload,
`size_of::<Report<16>>()` and `size_of::<ServerTable<8>>()`, and time per
576-octet message. Feeding real segment traffic requires an authorized
receive path (e.g. the device's own UDP socket on port 68) and is out of
scope for this package.

## Authored tests

- `src/*` unit tests: checked reads; fixed header parsing, length
  boundaries (239/240, max length), bad cookie, hlen clamping, redacting
  `Debug`; option iteration (Pad/End, missing End, data after End,
  truncated option, overload order options→file→sname, overload 1/2/invalid
  values, overload inside `file` ignored, option limit); typed view length
  validation for every analyzed code; address lists; client-id redaction;
  message type round trip; lease-timer rules and policy boundaries;
  mask contiguity; server table (counts, conflicts within/outside window,
  full table, zero capacity, expiry compaction).
- `tests/messages.rs`: end-to-end analysis of synthetic messages for every
  specification acceptance case.
- `tests/no_panic.rs`: proptest "never panics" with and without a valid
  cookie; option data stays within the message.
- `fuzz/fuzz_targets/analyze_message.rs`: libFuzzer harness.

## Static review (independent)

- Reviewer: reviewer-05. Date: 2026-12-19. Method: reading only; nothing compiled, formatted or executed. Validation remains **NOT_RUN**.
- Checked: every file in `src/`, `tests/`, `examples/`, `fuzz/`, `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md`. In detail:
  - Author's note on `ServerTable::observe`: `match existing { Some(entry) => .., None => self.entries.get_mut(self.len) .. }` compiles under NLL. The `&mut` held by `existing` is not used in the `None` arm and never leaves the function. That makes it NLL "problem case #2" (conditional control flow, accepted), not #3 (a conditional return of the borrow out of the function, rejected). `self.entries.iter_mut().take(self.len)` borrows disjoint fields. No restructuring was needed.
  - RFC 2131 §4.1 / RFC 2132 §9.3 overload order: the `options` field comes first, then `file` when the overload value has bit 1 set (values 1 and 3), then `sname` when it has bit 2 set (values 2 and 3). See `advance_field`. Only a single-octet value 1..=3 found in the `options` field is honoured. Option 52 inside `file`/`sname` is ignored.
  - Also checked: MSRV APIs (`first_chunk`/`split_first_chunk` 1.77, `core::net` 1.77, let-else with tuple patterns, `leading_ones`, `core::error::Error` 1.81); `&[u8]` vs `[u8; 4]` comparison of the cookie (`impl PartialEq<[A; N]> for &[B]`); `Policy<'static>::DEFAULT` returned as `Policy<'_>` (covariant); `&CONST` promotion for allowlists; slice patterns in `view`/`next`; derives needed by tests; field assignment on `#[non_exhaustive]` `Policy`/`Limits`/`OptionSummary`; no `std::` outside `cfg(test)`; panic paths (checked/saturating arithmetic, and `len += 1` guarded by `get_mut`).
  - Hand re-derivation of every unit and integration fixture: option layouts and counts (`good_offer` has 8 options), overload placement at `file` 108 / `sname` 44, the finding sets of `header_and_option_hygiene` (8 findings ≤ 16), the conflict window (400 ≤ 500, then 600/1000 > 500), expiry compaction, the /31 exemption (`leading_ones` = 31), mask contiguity cases, and lease-timer boundaries.
- Fixes made:
  - `src/analysis.rs` `read_options`: `while let Some(item) = options.next()` → `for item in options.by_ref()`. The iterator is not used in the loop body, so `clippy::while_let_on_iterator` would fail `cargo clippy -- -D warnings`. This is lint hygiene with no behaviour change, not a compile error.
- Open issues: none blocking.
- Compile-confidence estimate (not a compilation result): high.
