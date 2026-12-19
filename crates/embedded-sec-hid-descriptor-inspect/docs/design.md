# Design

## Problem

Interpret caller-supplied HID report descriptors read-only, on a heap-less
target, without panicking on adversarial bytes, and summarise what the
descriptor claims (applications, report IDs, report sizes) with findings for
malformed or review-worthy content. Specification:
`../../specifications/hid-descriptor-inspect.md`.

## Non-goals

Report data decoding, descriptor generation, full HID Usage Tables naming,
long-item semantics, deciding that a device is malicious.

## Evidence of gap (links, date checked 2026-12-19)

| Crate | Version | Finding |
|---|---|---|
| [hidreport](https://docs.rs/crate/hidreport/0.6.0/source/src/lib.rs) | 0.6.0 | Full parser and report decoding; uses `Vec`, no `no_std` attribute found; MIT. |
| [hidparser](https://docs.rs/crate/hidparser/2.0.0/source/Cargo.toml) | 2.0.0 | `cfg_attr(not(feature = "std"), no_std)` but `extern crate alloc` unconditionally; edition 2024; BSD-2-Clause-Patent. |
| [hidder-core](https://docs.rs/crate/hidder-core/0.1.0/source/README.md) | 0.1.0 | `no_std`, allocation-free item model and streaming tokenizer; no interpreter/findings; `rust-version = "1.85"`. |
| [hid-report](https://docs.rs/crate/hid-report/1.0.0/source/src/lib.rs) | 1.0.0 | `no_std` + `alloc`; item parse and pretty print. |
| [hid-types](https://codeberg.org/ericseppanen/usb-hid-utils) | 0.2.2 | `no_std` item types. hid-decode 0.3.1 not inspected. |
| [universal_serial_bus_host](https://crates.io/crates/universal_serial_bus_host) | 0.2.0 | `human_interface_device` module reads items and main items with refusals; Rust 1.85. |
| [usbd-hid](https://crates.io/crates/usbd-hid) | 0.10.2 | Device-side descriptor generation macros. |
| hid-report-descriptor | — | Not on crates.io (API: "does not exist"). |

Negative search results are not proof of absence. Decision: CREATE.

## Public API

- `items(&[u8]) -> Items` — fused iterator of `Result<Item, Error>`;
  `Item::{Short(ShortItem), Long(LongItem)}`; `ShortItem::{kind, unsigned,
  signed, data, prefix, tag, item_type, offset}`; tag enums with `Reserved(u8)`.
- `inspect::<R, A, F>(&[u8], &Limits, &mut Findings<F>) -> Summary<R, A>`.
- `Summary` accessors: `items`, `main_items`, `collections`, `max_depth`,
  `applications`, `applications_dropped`, `uses_report_id`, `report_id_count`,
  `reports`, `report`, `reports_dropped`, `has_keyboard`, `vendor_page_items`,
  `complete`.
- `ReportTotals { report_id, input_bits, output_bits, feature_bits }` with
  `bits(kind)` and `bytes(kind)`.
- `Usage { page, id }` with `kind() -> ApplicationKind`, `is_keyboard()`,
  `is_vendor_defined()`, `from_extended()`.
- `Finding { offset, kind }`, `FindingKind` (`severity()`, `code()`,
  `Display`), `Severity`, `Findings<N>`.

## Input/output formats

HID 1.11 §6.2.2.2 short items (prefix bits: size 1..0, type 3..2, tag 7..4;
size code 3 means 4 bytes; little-endian data) and §6.2.2.3 long items
(0xFE, `bDataSize`, `bLongItemTag`, data).

## Interpretation rules

- Global state: Usage Page, Logical Minimum (signed), Logical Maximum (signed
  and unsigned forms), Report Size, Report Count, Report ID. Physical extents,
  Unit and Unit Exponent are accepted but not stored. Push copies the state to
  a fixed 8-slot stack; overflowing Pushes are counted and matched by later
  Pops without restoring (so stack discipline stays consistent).
- Local state: first Usage and first Usage Minimum, cleared after every Main
  item. A 4-byte Usage carries its own page (extended usage, §6.2.2.8);
  shorter usages take the Usage Page in effect at the Main item.
- Collection: an Application collection is named by the first Usage, else the
  first Usage Minimum. Top-level applications are recorded (bounded);
  keyboard applications at any depth set `has_keyboard` and produce an Info
  finding. Nesting is a counter; no per-level storage.
- Data items (Input/Output/Feature): `Report Size × Report Count` with
  `checked_mul`; per report ID and kind `checked_add`, saturating at
  `u32::MAX` with one overflow finding. Constant (padding) fields count.
- Logical range: when Logical Minimum ≥ 0 the maximum is read unsigned
  (HID 1.11 §6.2.2.7 treats fields with non-negative extents as unsigned), so
  the common one-byte `0xFF` encoding of 255 is not reported; otherwise
  signed. Minimum above maximum is a Warning.
- Report IDs: 0 and > 255 are Errors and ignored; data items both before and
  after an ID is in effect → `ReportIdMixed` (§6.2.2.7: if one report uses an ID,
  all must).
- End-of-descriptor checks (unclosed collections, unpopped state) are skipped
  after truncation to avoid cascades; large-report checks always run on the
  tracked totals.

## Invariants

No `unsafe`, allocation or recursion; no panics (fixed-size arrays accessed
with `get`/`get_mut`, slice patterns for data decoding); each item advances
≥ 1 byte; tokenizer fused after its first error; every counter saturating.

## Resource limits (estimates)

`Summary<R, A>` ≈ `16R + 4A + 80` B; interpreter ≈ 300 B stack
(`Globals` ≈ 28 B × 9 plus flags); `Findings<F>` ≈ 24 B × F. Work
O(len × R).

## Error model

Tokenizer: `Error::Truncated { offset, needed, available }`. `inspect` is
infallible; truncation becomes a finding and `complete() == false`.

## Dependencies and features

No runtime dependencies; `alloc`/`std` reserved. Dev: `proptest`. Fuzz
package: `libfuzzer-sys`.

## Threat model

Device-controlled bytes. Mitigated: truncation, long-item overrun, deep
nesting (counter + finding), Push floods (fixed stack), arithmetic overflow
(checked), table/sink exhaustion (bounded, reported once, counted). Findings
never contain report data. Advisory findings (keyboard, vendor page) are
inputs to a human or policy decision, not verdicts.

## Open questions

- Optional bridge to the `hut` crate for usage names behind a feature.
- Delimiter handling and per-field listing (would need a caller buffer).
- Whether `MainItemOutsideCollection` should be an Error; HID 1.11 expects
  data items inside an application collection but hosts vary.
