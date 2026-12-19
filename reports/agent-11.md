# Report agent-11

Date: 2026-12-19. Phase: authoring only. Validation: NOT_RUN (no cargo, rustc,
rustfmt, examples or scripts executed; no git state changed).

## Capability: usb-descriptor-audit (P1)

- Decision: **CREATE** → `crates/embedded-sec-usb-descriptor-audit` (PORTABLE_NO_STD, DESIGNED_NOT_VERIFIED).
- Role: audits USB descriptors the caller supplies (device and full configuration blobs). It contains no USB stack, never talks to a device and generates no descriptors.
- Spec: `specifications/usb-descriptor-audit.md`. Task: `tasks/usb-descriptor-audit.md`.

### Research (2026-12-19, crates.io API and docs.rs source)

| Crate | Version | License | no_std / fit | Gap |
|---|---|---|---|---|
| universal_serial_bus_host | 0.2.0 | MIT OR Apache-2.0 | no_std, forbid(unsafe), edition 2024 / Rust 1.85 | Host-side walk refuses at the first problem; no ch. 9 findings or policy layer; MSRV above 1.81 |
| usb-descriptor-decoder | 0.1.0 | — | no_std + alloc, nightly features | Not usable on stable 1.81 |
| usb-device | 0.3.3 | MIT | no_std | Device side (descriptor writer) only |
| nusb | 0.2.9 | MIT OR Apache-2.0 | std | Host I/O library |
| rusb | 0.9.4 | MIT | std, libusb | Host I/O library |

Negative search results are not proof of absence.

### Delivered

- Bounded lazy descriptor iterator and typed views (device, configuration, interface, endpoint, IAD, BOS header, string header).
- `audit_device` and `audit_configuration`. They check chapter 9 structure and consistency: `wTotalLength`, `bNumInterfaces` / `bNumEndpoints`, alternate settings, duplicate endpoints, endpoint 0, `wMaxPacketSize` per speed (Table 9-14 rules), `bInterval`, `bMaxPacketSize0`, `bcdUSB`, string indexes, IAD ranges.
- Policy findings, all advisory: a keyboard (boot keyboard interface or caller-named HID interfaces) combined with mass storage or CDC; vendor-specific classes; DFU; classes outside an expected list.
- Bounded `Findings<N>` sink with a dropped counter and stable `usb.*` codes.

## Capability: hid-descriptor-inspect (P1)

- Decision: **CREATE** → `crates/embedded-sec-hid-descriptor-inspect` (PORTABLE_NO_STD, DESIGNED_NOT_VERIFIED).
- Spec: `specifications/hid-descriptor-inspect.md`. Task: `tasks/hid-descriptor-inspect.md`.

### Research (2026-12-19)

| Crate | Findings |
|---|---|
| hidreport 0.6.0 (MIT) | Full parser built on std/Vec. |
| hidparser 2.0.0 (BSD-2-Clause-Patent) | Uses alloc unconditionally; edition 2024. |
| hidder-core 0.1.0 (MIT OR Apache-2.0) | Allocation-free tokenizer only, with no interpreter; Rust 1.85. |
| hid-report 1.0.0 | Needs alloc. |
| hid-types 0.2.2 | Provides item types only. |
| usbd-hid 0.10.2 | Device-side generation. |
| hid-report-descriptor | Does not exist on crates.io. |

### Delivered

- Bounded short/long item tokenizer.
- Interpreter with:
  - global state and an 8-deep Push/Pop stack, where overflowed pushes are matched by later pops;
  - a collection depth counter and limit;
  - application usages, including extended 4-byte usages;
  - a report-ID bitset;
  - per-report input/output/feature bit totals using `checked_mul` / `checked_add` and saturating;
  - findings for every malformed case;
  - Info for a keyboard application, Review for vendor pages.

## Static self-review findings (all fixed unless noted)

1. HID `inspect()` first incremented the item counter and then decremented it again on a tokenizer error. It now counts only in the `Ok` arm.
2. The USB unit test `duplicate_address_same_alternate` held dead fixture edits. It was rewritten to build a 41-byte blob explicitly.
3. `Option::map_or(false, ..)` appeared three times (USB `audit.rs` ×2, HID `inspect.rs` ×1). Clippy `unnecessary_map_or` warns on it and the brief uses `-D warnings`. Replaced with `is_some_and` (stable since 1.70).
4. `emit(self.findings, ..)` inside `&mut self` methods relied on implicit reborrow. Made explicit (`&mut *self.findings`) in both crates.
5. The HID example's descriptor array length was declared as 47; the counted length is 43. Corrected.
6. Citation fix: the rule that reports with and without IDs must not be mixed is attributed to HID 1.11 §6.2.2.7 (Report ID), not §8.1, in `inspect.rs` and in the design doc.
7. Checked imports against their uses in every module of both crates (no unused imports found). Checked README/example/test names against the public re-exports. Every fixture length and offset was re-counted by hand and the expected findings traced through the code. Checked derive requirements: `[None; N]` / `[X; N]` arrays only for `Copy` types.
8. Not fixed (style): `Items::fail` in HID `item.rs` has a signature line longer than 100 columns. This is cosmetic for `cargo fmt`.

## Unresolved issues / assumptions

- The `BOOT_KEYBOARD` fixture (63 bytes) is transcribed from memory of HID 1.11 Appendix E.6, with its layout per B.1. It must be checked byte-for-byte against the PDF. Some printings list Logical/Usage Maximum as 101 (0x65) and others 255; the fixture uses 0x65.
- USB 3.x companion descriptors and SuperSpeed burst rules are not checked. Interface class 0x00 is accepted.
- `MainItemOutsideCollection` is a Warning; hosts differ in how they treat it.
- Logical Maximum is treated as unsigned when Logical Minimum ≥ 0. This is a documented heuristic.
- Possible future work: an optional bridge to universal_serial_bus_host (MSRV 1.85) and an optional `hut` naming bridge.
- Redacting `Debug` is not applied. Neither crate holds secrets; the USB crate never reads string descriptor contents, only their headers.
- Dev-dependency licenses were taken from crates.io metadata and not checked at the exact resolved version.
