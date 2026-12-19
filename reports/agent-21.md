# Report agent-21

Date: 2026-12-19. Capabilities: `service-inventory` (P1), `i2c-inventory` (P1).
Validation: **NOT_RUN** for everything below. Nothing was compiled, tested or executed.

## Research summary

### service-inventory — CREATE
Queries on crates.io API (`service inventory`, `port inventory`, `nmap xml`,
`network asset inventory`, `service fingerprint`, `open ports no_std`,
`banner grab`). Candidates: `nmap_xml_parser` 0.3.0 (MIT OR Apache-2.0; `std`
+ `roxmltree` per GitHub Cargo.toml; parser only), `gossan-core` 0.3.3 (MIT;
active scanner), `rustnmap-fingerprint` 1.0.0 (GPL-3.0-or-later, excluded),
`tmf638-service-inventory` 0.3.2 (telecom OSS API, unrelated). No `no_std`
bounded, authorization-tagged inventory with merge/diff/redacted export found
(negative result, not proof). Reuses `core::net::IpAddr` (core since 1.77).
Optional `serde` 1.0.230 — verified in local registry source that the
`core::net::IpAddr` `Serialize` impl is available without `std` on rustc ≥ 1.77.

### i2c-inventory — CREATE (+ REUSE embedded-hal / embedded-hal-mock)
Verified from tagged sources:
- embedded-hal 1.0.0 (`embedded-hal-v1.0.0` tag): `I2c<A = SevenBitAddress>`,
  `read/write/write_read/transaction`, `ErrorKind` `#[non_exhaustive]`
  {Bus, ArbitrationLoss, NoAcknowledge(NoAcknowledgeSource), Overrun, Other},
  `NoAcknowledgeSource` {Address, Data, Unknown} (exhaustive), `Error::kind()`;
  MSRV 1.60; MIT OR Apache-2.0.
- embedded-hal-mock 0.11.1 (`v0.11.1` tag): `eh1::i2c::{Mock, Transaction}`,
  `Transaction::{write(u8, Vec<u8>), read(u8, Vec<u8>)}`, `.with_error(ErrorKind)`,
  `Mock::new(&expectations)`, `Mock::done(&mut self)`; `read` asserts buffer
  length even when an error is attached; dropping without `.done()` panics.
- `dvcdbg` 0.3.0 `scan_i2c` sweeps by writing a control byte; no allowlist,
  budget, reserved policy or records. `embedded-hal-bus` 0.3.0 / `shared-bus`
  0.3.1 not needed (any `I2c` wrapper works).
- UM10204 Rev. 7.0 §3.1.12 reserved addresses cited and paraphrased
  (0x00–0x07, 0x78–0x7F; classes general call/START, CBUS, different bus
  format, future, Hs-mode code, 10-bit, device ID). Section number confirmed
  via NXP revision history quoted in search results; Rev. 7 table number not verified.

## Static self-review findings (fixed)

1. `diff`: original code matched on `(a.peek(), b.peek())` and called
   `a.next()` inside the arms — borrow-checker risk. Restructured to compute an
   `Ordering` first, then advance iterators.
2. `ExportOptions::with_*` mutated `self` fields inside `const fn`; replaced by
   struct-update syntax to avoid relying on const mutation rules.
3. Redundant `use core::fmt::Write as _;` inside an export test (already in
   scope via `use super::*`) removed to avoid an unused-import warning.
4. `#[must_use]` on `probe::classify` (returns `Result`, already must-use)
   removed (clippy `double_must_use`).
5. Crate-level docs of i2c-inventory linked to feature-gated items
   (`probe::scan`); changed to code spans so rustdoc without the feature has
   no broken intra-doc links.
6. RAM estimates recomputed field by field: service record slot ≈ 220–240 B
   (was 260–300), i2c record slot ≈ 48–56 B (was 32). README/spec/design/doc
   comments updated.
7. Checked: no `unwrap`/`expect`/indexing/`panic!` in non-test library code;
   only cast is a widening `u8 as u16` in a `const fn`; all loops bounded
   (`N`, A + B, ≤ 112); no recursion; `[const { None }; N]` (1.79) used for
   non-`Copy` slots, `[None; N]` only for the `Copy` i2c record; no let-chains
   or post-1.81 APIs; type params precede const params in generics.
8. API/doc consistency: README examples, spec API sketches, examples and tests
   use the same names (`Inventory::with_scope`, `observe`, `ObserveOutcome`,
   `write_jsonl`, `ExportOptions::redacted`, `ScanConfig::new`,
   `ScanPolicy::Allowlist`, `BusRiskAcknowledgement::accept_bus_side_effect_risk`,
   `record_presence`, `RecordOutcome`).

## Unresolved issues / assumptions

- `serde` impls (service-inventory) have no test (no serializer dev-dependency
  added); `serde = "1.0.230"` minimum is conservative (the version inspected).
- `proptest` 1.12 needs rustc ≥ 1.88 for host tests; library MSRV stays 1.81.
- `NoAcknowledge(Data)` is mapped to *present* (address phase acknowledged),
  deliberately deviating from "all NACK = absent"; documented.
- HALs that report a missing device with a kind other than
  `NoAcknowledge(Address|Unknown)` will stop the scan with `Error::Bus`.
- Zero-length-write support of the ESP32-S3 esp-hal I2C driver is unverified.
- On `Error::Bus`/`CapacityExhausted` mid-scan the partial `ScanReport` is not
  returned (inventory keeps the recorded results).
- Authorization references are opaque; integration with
  `embedded-sec-scope-policy` is left to callers (no cross-package dependency).
- Only banner truncation is exported (`banner_truncated`); product/version
  truncation is visible through the API only.
- `ServiceKey` `Debug` shows full addresses (developer diagnostics); export
  redaction is the privacy control.
