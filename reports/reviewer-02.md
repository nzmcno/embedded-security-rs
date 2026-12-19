# Report reviewer-02 (independent static review)

Date: 2026-12-19. Method: reading only. Nothing was compiled, formatted, tested or executed; Validation stays NOT_RUN. Confidence figures are estimates, not compilation results.

Scope: `crates/embedded-sec-ble-ad-analysis`, `crates/embedded-sec-ble-inventory`, `crates/embedded-sec-ble-gatt-audit`. All files in `src/`, `tests/`, `examples/`, `fuzz/` (ad-analysis only), `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md` were read.

## embedded-sec-ble-ad-analysis

| Location | Issue | Status |
|---|---|---|
| `src/data.rs` test `uri_scheme_code` (~l.841) | Fixture `[0x0A, 0x24, 0x17, '/', '/', 'x', '.', 't', 'e', 's']` has Length 0x0A (type + 9 data) but only 8 data octets follow, so `iter_ad` returns `LengthOverrun` and `one()`'s `unwrap()` panics. | FIXED: added the missing `b't'`; expected `rest` is now `"//x.test"` (matches the comment). |
| `src/beacon.rs` (`IBeacon`, `EddystoneFrame`), `src/data.rs` (`UuidList`), `src/analysis.rs` (`Summary` Debug prints `beacon`) | Derived `Debug` prints beacon identifiers (proximity UUID/major/minor, namespace/instance, EID, encoded URL octets) and raw UUID list bytes. Package AGENTS.md says `Debug` must not print opaque payload octets. | OPEN (policy decision; not a compile error). |
| `src/iter.rs` `impl<'a> AdIter<'a>` | May trigger `clippy::needless_lifetimes` under newer Clippy with `-D warnings`. | OPEN (lint only). |

Checked and OK: `AddressList::iter(self) -> impl Iterator<Item = [u8; 6]> + 'a` (`'a` is named in the bound, so edition-2021 capture works); MSRV APIs (`first_chunk`/`split_first_chunk` 1.77, `split_at_checked` 1.80, let-else, `core::error::Error` 1.81); `const fn` bodies; derives needed by tests; integration tests build `#[non_exhaustive]` enum variants (allowed) and match with wildcard arms; every fixture length and expected value worked out again by hand (iBeacon -59/-65 dBm, Eddystone UID/URL/TLM/EID, TLM 0x1880 = 6272, Base UUID expansion, the legacy 31/32 boundary, capacity N=0/1); lib.rs doc-test; fuzz harness; proptest 1.12 strategies.

Estimate of compile confidence: high.

## embedded-sec-ble-inventory

No definite errors found.

Author's notes, checked:

- Closure reborrow in `Inventory::observe`: the code already uses `match victim { Some(i) => self.slots.get_mut(i), None => None }`, so no closure returns a reborrow. The early-return `iter_mut().find` path and the field-disjoint `slots`/`stats` borrows are fine under NLL.
- Closure argument coercion in `least_recent`: `impl Fn(&Entry) -> bool` gives the passed closures a higher-ranked signature. `|(_, e)| pred(*e)` turns `&&Entry` into `&Entry`. OK.
- Lifetime capture in `Inventory::iter(&self) -> impl Iterator<Item = &Entry> + '_`: elision is allowed in the RPIT binding, `'_` is captured explicitly, and `N` is captured implicitly. OK.
- Also OK: `[const { None }; N]` (inline const, 1.79) and the `const fn` builders that assign fields of a by-value `self` (no drop glue).

All test expectations were worked out again by hand: eviction victims, the expiry boundary at 1000/1001, RSSI 127 being ignored, the 31-octet UTF-8 prefix, and the kind counts after RPA churn. The doc-test and the proptest 7-tuple were checked too.

Estimate of compile confidence: high.

## embedded-sec-ble-gatt-audit

No definite errors found.

- The per-characteristic `emit` closure captures `sink` mutably. It is passed as `&mut impl FnMut` and also called directly. OK.
- Calling `emit(..)` through a `&mut impl FnMut` parameter is OK.
- `&[]` promotion in `const fn Policy::new` is OK.
- External tests assign fields of the `#[non_exhaustive]` `Policy`. Field assignment is allowed. OK.
- All finding orders, counts, severities and `emitted`/`dropped` were worked out again by hand. The lib.rs doc-test gives 3 findings with max severity High.
- The proptest 8-tuple and `Range<u128>` strategies exist in proptest 1.12.

Estimate of compile confidence: high.

## Files edited

- `crates/embedded-sec-ble-ad-analysis/src/data.rs` (test fixture)
- `crates/embedded-sec-ble-ad-analysis/CHANGELOG.md`
- `crates/embedded-sec-ble-{ad-analysis,inventory,gatt-audit}/docs/validation.md` (appended "Static review (independent)")
- `reports/reviewer-02.md`
