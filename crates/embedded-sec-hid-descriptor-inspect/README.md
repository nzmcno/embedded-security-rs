# embedded-sec-hid-descriptor-inspect

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Read-only, bounded interpretation of HID report descriptors supplied by the
caller (for example fetched by a USB host from a device it is **authorized**
to assess, or extracted from firmware under review). It answers defensive
questions such as "does this device present a keyboard?", "does it expose a
vendor-defined channel?", "which report IDs exist and how large are the
reports?" and flags malformed descriptors — without heap, recursion or
panics.

It does not decode report data, generate descriptors or talk to a device.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (edition 2021) |
| Dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no allocation-dependent API yet |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust,ignore
use embedded_sec_hid_descriptor_inspect::{inspect, Findings, Limits, ReportKind, Summary};

let mut findings: Findings<16> = Findings::new();
// Room for 8 report IDs and 4 top-level application collections.
let summary: Summary<8, 4> = inspect(report_descriptor, &Limits::new(), &mut findings);

if summary.has_keyboard() { /* compare with the expected device function */ }
for usage in summary.applications() { /* usage.kind(): Keyboard, Mouse, ConsumerControl, VendorDefined, ... */ }
for report in summary.reports() { let _ = report.bytes(ReportKind::Input); }
for f in findings.iter() { /* f.kind.severity(), f.kind.code(), f.offset */ }
```

See `examples/inspect_report_descriptor.rs`. Pair with
`embedded-sec-usb-descriptor-audit`: interface numbers whose report descriptor
contains a keyboard can be passed as `Policy::keyboard_interfaces` there.

## What is reported

| Finding | Severity |
|---|---|
| Truncated item (short or long) — interpretation stops | Error |
| End Collection without collection, unclosed collections | Error |
| Pop without Push, Push beyond the 8-deep stack | Error |
| Report ID 0, Report ID > 255, data items with and without IDs | Error |
| Report Size × Report Count overflow, report total overflow | Error |
| Reserved item type/tag, reserved collection type, depth above limit | Warning |
| Application collection without usage, data item outside collections | Warning |
| Usage Page > 16 bits, inverted logical range, report above size limit | Warning |
| Vendor-defined usage page (0xFF00–0xFFFF) | Review |
| Keyboard application collection, long item skipped, unpopped Push, table full | Info |

Summary: item/main-item/collection counts, maximum depth, top-level
application usages, report-ID set, per-report input/output/feature bit totals
(and wire bytes including the ID prefix), keyboard flag, vendor-page count,
completeness.

## Resource use (estimates, not measurements)

- `Summary<R, A>`: about `16 × R + 4 × A + 80` bytes.
- Interpreter: global state ~28 bytes × (1 + 8 stack slots) plus flags,
  ~300 bytes of stack.
- `Findings<F>`: about `24 × F` bytes on 32-bit targets.
- Work: O(descriptor length × R) (report table lookup per data item).

## Limitations and unsupported cases

- Report data is not decoded; fields are not listed individually.
- Physical extents, units and designators are tokenized but not interpreted.
- Delimiter sets are not interpreted (the first Usage wins for naming).
- Logical Maximum is read as unsigned when Logical Minimum is non-negative;
  this tolerates the common one-byte `0xFF` encoding of 255.
- Only usages needed for classification are named; everything else is kept as
  numeric page/ID.
- A device may present different descriptors over time; a clean result is not
  evidence of benign behaviour.

## Reused crates vs. new code

All code is new, written from the HID 1.11 specification and HID Usage Tables
identifiers. Existing parsers (`hidreport` — std; `hidparser`, `hid-report` —
need `alloc`; `hidder-core` — tokenizer only, Rust 1.85) were reviewed and not
used; see `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
