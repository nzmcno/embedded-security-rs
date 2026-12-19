# Specification: embedded-sec-hid-descriptor-inspect

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE (bounded tokenizer + security-oriented summary/findings) |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (code authored afterwards by agent-11) |
| Validation | NOT_RUN |

## Problem

A HID report descriptor tells a host what a device *claims* to be: a keyboard,
a mouse, a consumer-control remote, a vendor-defined channel, and how large its
reports are. For authorized defensive review (e.g. "this badge reader should
not present a keyboard", "this sensor exposes a vendor-defined feature report")
an operator needs a read-only, heap-free, panic-free interpretation of supplied
report descriptor bytes that produces a compact summary and typed findings for
malformed or review-worthy content.

## Non-goals

- Decoding report *data* (field extraction from live reports).
- Generating descriptors (see `usbd-hid`, `hidder`).
- Full HID Usage Tables name database (only the handful of usages needed for
  classification are named; everything else is kept as numeric page/id).
- Interpreting long items (they are length-checked and skipped, HID 1.11
  §6.2.2.3 reserves them).
- Deciding whether a device is malicious; keyboard/vendor findings are advisory.

## Evidence of gap

Searches on 2026-12-19 (crates.io API queries `hid report descriptor`, `hid
descriptor parser`; docs.rs source inspection of `lib.rs`/`Cargo.toml`).
Negative search results are not proof of absence. The brief's suggested
`hid-report-descriptor` crate does not exist on crates.io (API returned "does
not exist").

| Crate | Version | URL | What it does | Missing | License |
|---|---|---|---|---|---|
| hidreport | 0.6.0 | https://docs.rs/crate/hidreport/0.6.0/source/src/lib.rs | Parses descriptors into reports/fields; report decoding | Uses `Vec`/std (no `no_std` attribute found); no security summary | MIT |
| hidparser | 2.0.0 | https://docs.rs/crate/hidparser/2.0.0/source/Cargo.toml | `no_std` + `alloc` parser into report structures | Requires `alloc`; edition 2024; BSD-2-Clause-Patent (needs license review); no findings | BSD-2-Clause-Patent |
| hidder-core | 0.1.0 | https://docs.rs/crate/hidder-core/0.1.0/source/README.md | Allocation-free item model, encoder, streaming item parser | Tokenizer only (no global/local state machine, no report sizing, no findings); `rust-version = "1.85"`; 0.1.0 created 2026-08-20 | MIT OR Apache-2.0 |
| hid-report | 1.0.0 | https://docs.rs/crate/hid-report/1.0.0/source/src/lib.rs | `no_std` + `alloc` item parse and pretty print | Requires `alloc`; no interpretation summary or findings | MIT OR Apache-2.0 |
| hid-types / hid-decode | 0.2.2 / 0.3.1 | https://codeberg.org/ericseppanen/usb-hid-utils | `no_std` HID item types (hid-types); decoding utilities | hid-decode not inspected; no security findings found in hid-types | MIT |
| universal_serial_bus_host (`human_interface_device`) | 0.2.0 | https://crates.io/crates/universal_serial_bus_host | `no_std` item reader and main-item parser with refusals | Edition 2024 / Rust 1.85; driver-oriented refusals, not audit findings | MIT OR Apache-2.0 |
| usbd-hid | 0.10.2 | https://crates.io/crates/usbd-hid | Device-side descriptor generation via proc macros | Generation, not inspection | MIT OR Apache-2.0 |
| hut | 0.6.0 | https://crates.io/crates/hut | HID Usage Tables names | Name database only (could be an optional future bridge) | MIT |

Decision: CREATE. The tokenizer is ~60 lines; the gap is the bounded
interpreter (global stack, report bit totals, collection balance) plus
security-oriented findings on a 1.81 MSRV, alloc-free target. Implemented
independently from the HID 1.11 specification text (paraphrased, cited by
section). No code copied from any crate above.

## Public API (sketch)

```rust,ignore
pub fn items(descriptor: &[u8]) -> Items<'_>;                 // lazy tokenizer
impl<'a> Iterator for Items<'a> { type Item = Result<Item<'a>, Error>; }
pub enum Item<'a> { Short(ShortItem<'a>), Long(LongItem<'a>) }
impl ShortItem<'_> { fn kind(&self) -> ItemKind; fn unsigned(&self) -> u32; fn signed(&self) -> i32; }

pub struct Limits { pub max_collection_depth: u32, pub large_report_bits: u32 }
pub fn inspect<const R: usize, const A: usize, const F: usize>(
    descriptor: &[u8], limits: &Limits, findings: &mut Findings<F>) -> Summary<R, A>;
impl<const R: usize, const A: usize> Summary<R, A> {
    fn applications(&self) -> &[Usage]; fn reports(&self) -> &[ReportTotals];
    fn uses_report_id(&self, id: u8) -> bool; fn has_keyboard(&self) -> bool; ... }
```

## Input/output formats

Input: raw report descriptor bytes (HID 1.11 §6.2.2). Short item prefix: bits
1..0 `bSize` (0,1,2,3 → 0,1,2,4 data bytes), bits 3..2 `bType` (Main, Global,
Local, Reserved), bits 7..4 `bTag`; data little-endian. Long item: prefix 0xFE,
`bDataSize`, `bLongItemTag`, data.

Output: `Summary` (counts, top-level application usages, report-ID bitmap,
per-report input/output/feature bit totals) and `Finding`s with byte offsets.

## Invariants

- No panic, no `unsafe`, no allocation, no recursion.
- Every item advances ≥ 1 byte; tokenizer is fused after the first error.
- Global stack depth bounded by `GLOBAL_STACK_DEPTH` (8); Push beyond it is a
  finding and the state is not saved.
- Collection nesting is a counter (no storage per level); exceeding
  `max_collection_depth` is a finding.
- All bit arithmetic uses `checked_mul`/`checked_add`; overflow is a finding.

## Resource limits

- `Summary<R, A>`: `R * size_of::<ReportTotals>()` (~16 B) + `A * 4` B + 32 B
  report-ID bitmap + counters (estimate).
- Interpreter: global state ~40 B × (1 + 8 stack) ≈ 360 B stack (estimate).
- `Findings<F>`: `F * size_of::<Option<Finding>>()` (~24 B estimate).
- Work: O(len × R) (report table lookup per data main item).

## Error model

Tokenizer `Error::Truncated { offset, needed, available }` (`#[non_exhaustive]`,
`Display`, `core::error::Error`). `inspect` never fails: truncation becomes a
`Truncated` finding and `Summary::complete() == false`.

## Dependencies / features

None. Features `alloc`, `std` reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Independent implementation from the public HID 1.11 specification (§5.x,
§6.2.2.x, Appendix B, Appendix E) and HID Usage Tables page/usage numbers
(factual identifiers). The boot keyboard test vector is the functional example
descriptor from HID 1.11 Appendix E.6 whose report layout is defined in
Appendix B.1; it is cited, commented per byte, and used only as a test vector.

## Threat model

Untrusted device-supplied bytes. Threats: truncated items, long-item lengths
past the end, deep nesting, Push floods, Report Size × Count overflow, huge
report totals, report table exhaustion, finding floods. All are bounded and
reported. Findings never include report data. A device can present different
descriptors at different times; a clean result is not proof of benign
behaviour.

## Synthetic examples

- HID 1.11 Appendix E.6 boot keyboard descriptor (63 bytes).
- Hand-built mouse, consumer control, vendor-defined page (0xFF00) descriptors.
- Malformed: unbalanced End Collection, Pop without Push, Report ID 0, mixed
  report IDs, Report Size 0xFFFFFFFF × Count 2, truncated 4-byte item, long
  item overrunning the buffer.

## Acceptance cases

1. Boot keyboard → one application (0x01/0x06), input 64 bits, output 8 bits,
   no report IDs, `KeyboardApplication` info finding, no errors.
2. End Collection at depth 0 → `EndCollectionWithoutCollection`; unclosed
   collection → `UnclosedCollections`.
3. Pop without Push → `PopWithoutPush`; 9 Pushes → `GlobalStackOverflow`.
4. Report ID 0 → `ReportIdZero`; data item before first Report ID and after →
   `ReportIdMixed`.
5. Report Size × Count overflow → `ReportFieldOverflow`.
6. Total above `large_report_bits` → `LargeReport`.
7. Usage Page 0xFF00 → `VendorDefinedUsagePage`.
8. Truncated short item / long item → `Truncated` finding, `complete() == false`.
9. Property: arbitrary bytes never panic; tokenizer offsets strictly increase.

## Validation status

NOT_RUN.
