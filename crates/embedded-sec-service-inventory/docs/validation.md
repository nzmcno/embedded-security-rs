# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo doc --no-deps --all-features
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --features serde --no-default-features --target thumbv7em-none-eabihf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 build --no-default-features   # MSRV check of the library only
```

Note: `proptest` 1.12 declares `rust-version = "1.88"`; host tests therefore
need a newer toolchain than the library MSRV (1.81). Dev-dependencies do not
affect the library build.

## Hardware validation plan

Pure data crate; no hardware interaction. On ESP32-S3: build for
`xtensa-esp32s3-none-elf`, place `Inventory<64>` in a `static`, measure
`size_of::<ServiceRecord>()` and `size_of::<Inventory<64>>()` against the
estimates in the README, and time `observe`/`write_jsonl` for N = 64.

## Authored tests

- Unit: `error` (Display style), `text` (charset, length 0/1/max/max+1, >255
  capacity cap, truncation flag, redacted Debug), `record` (port 0, key order,
  ChangeSet, apply/compare semantics, saturating counter), `inventory`
  (insert/refresh/update/stale, capacity 0/2, ordering, scope mismatch,
  remove/expiry, queries), `diff` (empty, mixed, truncated output, times
  ignored), `export` (escaping incl. 0x00/0x7F/0xFF, exact JSON line, redaction
  boundaries v4 0/25/32/200 and v6 0/32/64/128/255, RFC 5952 text, sink error
  propagation).
- Integration (`tests/public_api.rs`): end-to-end observe/merge/query/export,
  hostile long banner, snapshot diff with IPv6, capacity exhaustion.
- Property (`tests/properties.rs`): arbitrary observation sequences keep order
  and time invariants; export is single-line ASCII; JSON strings never contain
  raw controls; `diff(x, x)` is identical.

## Static review (independent)

- Reviewer: reviewer-06. Date: 2026-12-19. Method: reading only; nothing was
  compiled or executed (Validation stays NOT_RUN).
- Checked: every file in `src/`, `tests/`, `examples/`, `Cargo.toml`,
  README, docs, notices. Imports/paths, const fn bodies (`Option::as_ref`,
  `Result` construction, struct update), inline `[const { None }; N]` (Rust
  1.79, within the 1.81 MSRV), Copy/Clone/PartialEq/Debug derives needed by
  field copies and tests, borrow flow in `observe`/`remove_at`, slice
  coercions (`&[]`, `&mut []`), integration tests use only the public API,
  `#[non_exhaustive]` structs built only through constructors outside the
  crate. Hand-recomputed: JSON escaping vector, the exact JSON line,
  IPv4 /25 and IPv6 /32, /64 masks and the RFC 5952 text
  `2001:db8:0:1::/64`, diff and expiry expectations.
- `serde` feature: no derive macro is used (hand-written `Serialize` impls),
  so `features = ["derive"]` is not needed. `core::net::IpAddr: Serialize`
  confirmed in local `serde_core-1.0.230/src/ser/impls.rs` under
  `#[cfg(any(feature = "std", not(no_core_net)))]`; `no_core_net` is set by
  its build script only for rustc < 1.77, so the impl exists with
  `default-features = false` at MSRV 1.81. `serde::ser::{Serialize,
  SerializeStruct, Serializer}` are re-exported from `serde_core`.
- Fixes: THIRD_PARTY_NOTICES now lists the transitive `serde_core` dependency.
  No code errors found.
- Open issues: (1) the `serde` `Serialize` output of `ServiceRecord` includes
  the full address and banner bytes (no redaction, unlike
  `ExportOptions::redacted()`); document or offer a redacted wrapper.
  (2) `proptest` 1.12 requires Rust 1.88 for host tests (already noted).

## Follow-up (followup-02)

Date: 2026-12-19. Validation: **NOT_RUN**. Nothing was compiled or run.

- Resolves reviewer-06 open item (1), "`Serialize for ServiceRecord` emits full address and banner
  bytes". The raw impl (`src/serde_impl.rs`) is kept, and the module docs now say clearly that it
  emits raw values.
- New opt-in `RedactedRecord<'a>` (`src/serde_impl.rs`, re-exported under `cfg(feature = "serde")`).
  It applies `ExportOptions` through the existing `redact_addr`. Output fields:
  `key { addr (masked), prefix_len, transport, port }`, `banner` (`None` when `include_banner` is
  false), `banner_len` and `banner_truncated` (length and flag only, no digest), plus the
  remaining raw-impl fields. `Debug` shows options only.
- New tests in `tests/serde_redacted.rs` (`#![cfg(feature = "serde")]`). They use a minimal
  in-test `Serializer` (`TextSer`), so no serializer dev-dependency is added. Coverage: raw impl
  still raw; exact preset output (`192.0.2.77` → `192.0.2.0/24`, banner length 21); caller prefix
  lengths (IPv4 /16, IPv6 /32 → `2001:db8::`); IPv6 preset /48 → `2001:db8:1::`; prefix
  boundaries 0 and clamped (200 → 32); `ExportOptions::new()` passes full values; truncated
  (len 64, flag true) and absent banners; redacting `Debug`.
- Run with `cargo test --features serde --test serde_redacted` (also covered by
  `cargo test --all-features`). The test serializer implements `collect_str`, which `serde_core`
  requires when built without `alloc`. Without that impl it would not compile in the
  `default-features = false` configuration.
