# Design

## Problem

Validate USB descriptor bytes supplied by an authorized operator (typically
obtained by a host from a device under assessment) against USB 2.0 chapter 9
and flag security-relevant configurations for review, on a heap-less
microcontroller, without panicking on adversarial input and reporting many
findings in one pass. Specification: `../../specifications/usb-descriptor-audit.md`.

## Non-goals

USB host/device stack, transfers, enumeration, device emulation; string
content decoding; BOS capability decoding; class-specific semantics (HID
report descriptors live in `embedded-sec-hid-descriptor-inspect`); deciding
that a device is malicious.

## Evidence of gap (links, date checked 2026-12-19)

| Crate | Version | Finding |
|---|---|---|
| [universal_serial_bus_host](https://crates.io/crates/universal_serial_bus_host) | 0.2.0 | `no_std`, allocation-free chapter 9 parser and configuration walk, MIT OR Apache-2.0. Edition 2024 / `rust-version = "1.85"` ([Cargo.toml](https://docs.rs/crate/universal_serial_bus_host/0.2.0/source/Cargo.toml)); driver-style refusal on first problem; no policy findings. Created 2026-12-11. |
| [usb-descriptor-decoder](https://docs.rs/crate/usb-descriptor-decoder/0.1.0/source/src/lib.rs) | 0.1.0 | `no_std` + `alloc`, needs nightly features `let_chains`, `if_let_guard`; tree decoder, no validation. |
| [usb-device](https://docs.rs/crate/usb-device/0.3.3/source/src/descriptor.rs) | 0.3.3 | Device side; `DescriptorWriter` writes descriptors; no parser for supplied bytes. |
| [nusb](https://docs.rs/crate/nusb/0.2.9/source/src/lib.rs) | 0.2.9 | Host library, `std`/OS backed, `descriptors` module; no security policy. |
| [rusb](https://crates.io/crates/rusb) | 0.9.4 | libusb FFI, `std`. |
| [usbd-hid](https://crates.io/crates/usbd-hid) | 0.10.2 | Device-side descriptor generation. |
| [usbwatch](https://crates.io/crates/usbwatch) | 0.1.0 | Offline inspection tool; not inspected beyond crates.io metadata. |

Negative search results are not proof of absence. Decision: CREATE.

## Public API

- `descriptors(&[u8]) -> Descriptors` (fused iterator of `Result<RawDescriptor, Error>`),
  `RawDescriptor::view() -> Result<DescriptorView, Error>`.
- Typed views: `DeviceDescriptor`, `ConfigurationDescriptor`,
  `InterfaceDescriptor`, `EndpointDescriptor`, `InterfaceAssociationDescriptor`,
  `StringDescriptorHeader`, `BosDescriptor`, each with `parse(&[u8])`.
- `audit_device`, `audit_configuration` (const-generic `Findings<N>` sink).
- `AuditConfig { speed, max_string_index, policy }`, `Policy { expected_classes,
  keyboard_interfaces, review_* flags }`, `ClassPattern`, `ClassTriple`, `UsbClass`.
- `Finding { offset, kind }`, `FindingKind` (`severity()`, `code()`, `Display`),
  `Severity { Info, Review, Warning, Error }`.

Layering: the iterator/views are the data layer; the audits are the analysis
layer; the caller supplies policy. No trait was introduced (single
implementation, no adapter seam).

## Input/output formats

Little-endian descriptor layouts per USB 2.0 §9.6. Offsets in findings are
byte offsets into the slice passed to the audit function.

## Invariants

- No `unsafe`, no allocation, no recursion, no panics on input (all indexing
  is on fixed-size arrays obtained with `first_chunk`, or via `get`).
- Each descriptor step advances by `bLength >= 2`; iteration ends at the first
  structural error.
- `wTotalLength` limits the walk when it is shorter than the input; when it
  is longer, or smaller than the header, all supplied bytes are walked.
- Count checks that depend on seeing the whole blob (interface count, last
  interface's endpoint count, dangling association) are skipped when the walk
  stopped early, to avoid cascading findings.
- Policy findings are emitted at most once per interface descriptor; the
  keyboard-combination finding at most once per configuration.

## Resource limits (estimates)

- `Findings<N>`: `N × size_of::<Option<Finding>>()`; `FindingKind`'s largest
  variant holds a `usize` plus small fields, so ~24–32 bytes per slot on 32-bit
  targets.
- Auditor state: `ByteSet` × 2 (64 B), `[Option<u8>; 32]` (64 B), current
  interface, counters, summary (~40 B): ~200 B stack.
- Work: O(input length + interfaces × allowlist length).

## Error model

`Error` only for unusable headers (`Truncated`, `WrongDescriptorType`) and
for the iterator/view API (`LengthTooSmall`, `Overrun`, `TooShortForType`).
Everything else is a `Finding`. A full sink drops findings and counts them.

## Dependencies and features

No runtime dependencies. `alloc`/`std` features are reserved. Dev:
`proptest`. Fuzz package: `libfuzzer-sys`.

## Threat model

Input is attacker-controlled (a malicious device chooses every byte).
Mitigations: checked access, bounded iteration, bounded sink, saturating
counters. Findings contain only numeric descriptor fields. A device may lie;
the policy layer is advisory and a clean result is not proof of safety.
Descriptors are not secrets; vendor/product IDs are reported only in the
parsed `DeviceDescriptor`, never in findings.

## Open questions

- Optional bridge to `universal_serial_bus_host` once the repository MSRV
  reaches 1.85 (would share the typed walk; policy layer stays here).
- USB 3.x specifics (bcdUSB 0x0210 for USB 3 devices at high speed, companion
  descriptor burst/mult checks, BOS requirement for bcdUSB ≥ 0x0201) are not
  checked yet; they need careful verification against the USB 3.2 text.
- Interface class 0x00 is accepted silently at interface level (assigned only
  for device level); a stricter check could be added.
