# Specification: embedded-sec-usb-descriptor-audit

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE (analysis/policy layer with an independent bounded parser) |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (code authored afterwards by agent-11) |
| Validation | NOT_RUN |

## Problem

An operator who has *authorized* access to a USB device (for example a host
reading a device it is allowed to inspect, or a gateway that captured the
`GET_DESCRIPTOR` replies) needs to check the supplied descriptor bytes for
specification violations and for security-relevant configuration that merits
human review: a composite device that exposes a keyboard together with mass
storage or a serial (CDC) function ("BadUSB-like" combination), vendor-specific
interfaces nobody expected, or a Device Firmware Upgrade (DFU) interface. The
check must run on a microcontroller without heap, must never panic on
adversarial bytes, and must report *many* findings in one pass instead of
refusing at the first problem.

Role is explicit: this crate analyses descriptor bytes the caller already
obtained. It contains no USB stack, performs no transfer, does not enumerate,
and never acts as a device.

## Non-goals

- USB host or device stack, control transfers, enumeration state machine.
- Class-specific descriptor semantics beyond counting/length checks (HID
  report descriptors are handled by `embedded-sec-hid-descriptor-inspect`).
- String descriptor content (only the header: length and code-unit count).
- BOS device-capability decoding (only the BOS header).
- SuperSpeed endpoint companion semantics (counted and length-checked only).
- Deciding whether a device is malicious. Policy findings are advisory.

## Evidence of gap

Searches on 2026-12-19 (crates.io API queries `usb descriptor`, `usb descriptor
parser`, `usb descriptors no_std`; docs.rs source inspection). Negative search
results are not proof of absence.

| Crate | Version | URL | What it does | Missing for this capability | License |
|---|---|---|---|---|---|
| universal_serial_bus_host | 0.2.0 (created 2026-12-11) | https://crates.io/crates/universal_serial_bus_host , https://docs.rs/crate/universal_serial_bus_host/0.2.0/source/Cargo.toml | `#![no_std]`, `#![forbid(unsafe_code)]`, allocation-free chapter 9 descriptor parsing, configuration walk, class helpers, Kani proofs | Edition 2024 / `rust-version = "1.85"` (repo floor is 1.81); parsers *refuse* at the first problem (driver semantics) instead of collecting audit findings; no security policy findings (keyboard+storage combination, DFU, vendor class allowlist); 8 days old at check time | MIT OR Apache-2.0 |
| usb-descriptor-decoder | 0.1.0 | https://docs.rs/crate/usb-descriptor-decoder/0.1.0/source/src/lib.rs | `no_std` + `alloc` tree decoder | Requires nightly features (`let_chains`, `if_let_guard`), allocates, no validation findings | MIT OR Apache-2.0 |
| usb-device | 0.3.3 | https://docs.rs/crate/usb-device/0.3.3/source/src/descriptor.rs | `no_std` device-side stack; `DescriptorWriter` *writes* descriptors | Device role only, no parser/validator of supplied descriptors | MIT |
| nusb | 0.2.9 | https://docs.rs/crate/nusb/0.2.9/source/src/lib.rs | Host USB library with a `descriptors` module | `std`, OS-backed host access; no security policy | Apache-2.0 OR MIT |
| rusb | 0.9.4 | https://crates.io/crates/rusb | libusb bindings | `std` + C library FFI; host only | MIT |
| usbd-hid / usbd-human-interface-device | 0.10.2 / 0.6.1 | https://crates.io/crates/usbd-hid | Device-side HID descriptor generation | Not a parser of supplied descriptors | MIT OR Apache-2.0 / MIT |
| usbwatch | 0.1.0 | https://crates.io/crates/usbwatch | "Offline USB descriptor and recorded-session inspection" | Not inspected beyond metadata (13 downloads); no_std status unverified | MIT |

Decision: CREATE. The gap is the audit/policy layer (multi-finding validation
plus security review findings) for a 1.81 MSRV no_std target. The descriptor
walk itself is small (chapter 9 is a flat TLV list) and is re-implemented
independently from the USB 2.0 specification so the crate stays
dependency-free. A future optional bridge to `universal_serial_bus_host` is an
open question once the repository MSRV moves to ≥ 1.85.

## Public API (sketch)

```rust,ignore
pub fn descriptors(bytes: &[u8]) -> Descriptors<'_>;          // lazy TLV iterator
impl<'a> Iterator for Descriptors<'a> { type Item = Result<RawDescriptor<'a>, Error>; }
impl<'a> RawDescriptor<'a> { pub fn view(&self) -> Result<DescriptorView<'a>, Error>; }
pub enum DescriptorView<'a> { Device(..), Configuration(..), Interface(..), Endpoint(..),
    InterfaceAssociation(..), String(StringDescriptorHeader), Bos(BosDescriptor), Other(RawDescriptor<'a>) }
DeviceDescriptor::parse(&[u8]) -> Result<DeviceDescriptor, Error>;   // likewise for other views

pub struct AuditConfig<'a> { pub speed: Option<Speed>, pub max_string_index: Option<u8>, pub policy: Policy<'a> }
pub struct Policy<'a> { pub expected_classes: &'a [ClassPattern], pub keyboard_interfaces: &'a [u8], .. }
pub fn audit_device<const N: usize>(bytes, &AuditConfig, &mut Findings<N>) -> Result<DeviceDescriptor, Error>;
pub fn audit_configuration<const N: usize>(bytes, &AuditConfig, &mut Findings<N>) -> Result<ConfigurationSummary, Error>;
pub struct Findings<const N: usize>;   // bounded sink, counts dropped findings
pub struct Finding { pub offset: usize, pub kind: FindingKind }  // kind.severity(), kind.code()
```

## Input/output formats

- Device descriptor: 18 bytes, little-endian multi-byte fields (USB 2.0 §9.6.1).
- Configuration blob: configuration (or other-speed configuration) header of 9
  bytes followed by interface association (8), interface (9), endpoint (7, or 9
  for audio-class extensions) and class-specific descriptors, as returned by
  `GET_DESCRIPTOR(CONFIGURATION)` with `wTotalLength` bytes (USB 2.0 §9.4.3,
  §9.6.3–§9.6.6; Interface Association Descriptor ECN).
- Output: typed views, a `ConfigurationSummary`, and `Finding`s with byte
  offsets into the supplied blob.

## Invariants

- No panic, no `unsafe`, no allocation, no recursion.
- Every descriptor step advances by `bLength >= 2`; the walk is bounded by the
  input length (and by `wTotalLength` when it is shorter than the input).
- A walk error (bLength < 2, bLength past the end) stops the walk and is
  reported as a finding; previously collected findings are kept.
- Unknown descriptor types and class codes are preserved (`Unknown(u8)`), not
  guessed.
- Speed-dependent checks run only when the caller supplies the bus speed.

## Resource limits

- `Findings<N>`: `N * size_of::<Option<Finding>>()` (estimate 24–32 bytes per
  slot on 32-bit targets) plus a dropped counter. Overflow increments
  `dropped()`; the audit continues.
- Walk state: two 256-bit interface bitsets (64 B), 32-entry endpoint owner
  table (64 B), small counters: about 200 B of stack (estimate, not measured).
- Work: O(input length); per descriptor O(1) except the allowlist scan
  O(len(expected_classes) + len(keyboard_interfaces)).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`Truncated`, `WrongDescriptorType`, `LengthTooSmall`, `Overrun`,
`TooShortForType`. `audit_*` return `Err` only when the input cannot be
interpreted at all (too short for the header or wrong header type); everything
else is a `Finding`.

Findings carry `Severity`: `Error` (violates USB 2.0 chapter 9), `Warning`
(legal but inconsistent or suspicious), `Review` (security policy heuristic –
may be benign), `Info`.

## Dependencies / features

None. Features: `alloc`, `std` (reserved; no allocation-dependent API yet).
Dev: `proptest`. Fuzz: `libfuzzer-sys` (separate fuzz package).

## Licensing rationale

Independently authored from the public USB 2.0 specification (chapter 9,
cited by section and paraphrased), the USB-IF "Defined Class Codes" page and
the USB DFU 1.1 class code assignment. No third-party code copied. MIT OR
Apache-2.0.

## Threat model

Input bytes come from an untrusted, possibly malicious device. Threats: crafted
lengths causing out-of-bounds reads or infinite loops (mitigated: checked
`get`, progress ≥ 2 bytes, fused iterator); integer overflow in offset/count
arithmetic (checked/saturating); finding floods exhausting memory (bounded
sink with dropped counter); misleading policy results (findings are labelled
advisory; a device can lie in its descriptors, so absence of a finding is not
evidence of safety). Descriptors may contain vendor/product IDs; they are not
secrets and are not redacted. String *content* (e.g. serial numbers) is never
parsed.

## Synthetic examples

All fixtures are hand-built and commented per byte with placeholder IDs
(`idVendor = 0xFFFF`, `idProduct = 0x0001`; no real vendor's IDs). Examples: a full-speed HID boot keyboard configuration, a
composite keyboard + mass storage configuration, a configuration with a DFU
runtime interface, a vendor-specific interface, malformed lengths.

## Acceptance cases

1. Valid device descriptor (full speed, MPS0 64) → no findings.
2. Device descriptor shorter than 18 bytes → `Err(Truncated)`; bLength 17 in an
   18-byte slice → `DescriptorShorterThanStandard`.
3. bMaxPacketSize0 = 9 with bcdUSB 0x0200 → `MaxPacketSize0BcdMismatch`.
4. High speed with bcdUSB 0x0110 → `BcdUsbSpeedMismatch`.
5. Configuration with wTotalLength larger/smaller than the input → finding.
6. bNumInterfaces = 2 but one interface → `InterfaceCountMismatch`.
7. bNumEndpoints = 2 but one endpoint → `EndpointCountMismatch`.
8. Endpoint address 0x80 / duplicate 0x81 in two interfaces → findings; the
   same address in two alternate settings of one interface → no finding.
9. Bulk wMaxPacketSize 512 at full speed → `InvalidMaxPacketSize`; bulk at low
   speed → `TransferTypeNotAllowedAtSpeed`.
10. Interrupt bInterval 0, high-speed interrupt bInterval 17 → `InvalidInterval`.
11. String index 5 with `max_string_index = Some(3)` → `StringIndexOutOfRange`.
12. Keyboard + mass storage, not allowlisted → `KeyboardWithStorageOrCdc`;
    with both triples allowlisted → no such finding.
13. Interface class 0xFE/0x01 → `DfuInterface`; class 0xFF → `VendorSpecificInterface`.
14. bLength 0/1 inside a configuration → `DescriptorLengthTooSmall`, walk stops.
15. Property: arbitrary bytes never panic; iterator offsets strictly increase.

## Validation status

NOT_RUN.
