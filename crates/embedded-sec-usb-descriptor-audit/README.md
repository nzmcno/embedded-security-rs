# embedded-sec-usb-descriptor-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free validation and security review of USB device and
configuration descriptor bytes that the caller already obtained — for example
a USB host (an ESP32-S3 in OTG host mode, a test fixture, a desktop tool) that
read `GET_DESCRIPTOR` replies from a device it is **authorized** to inspect.
The crate checks the bytes against USB 2.0 chapter 9 and reports
security-relevant configurations for human review: a keyboard interface
combined with mass storage or CDC ("BadUSB-like" composite), unexpected
vendor-specific interfaces, and Device Firmware Upgrade (DFU) interfaces.

Role is explicit: **no USB stack, no transfers, no enumeration, never acts as
a device.** Input is a byte slice; output is a summary plus typed findings.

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
use embedded_sec_usb_descriptor_audit::{
    audit_configuration, audit_device, AuditConfig, ClassPattern, Findings, Policy, Speed,
};

let expected = [ClassPattern::exact(0x03, 0x01, 0x01)]; // only a boot keyboard expected
let config = AuditConfig::new()
    .with_speed(Speed::Full)            // speed the caller observed on the bus
    .with_max_string_index(2)           // highest string index the device answered
    .with_policy(Policy::new().with_expected_classes(&expected));

let mut findings: Findings<16> = Findings::new();
let device = audit_device(&device_bytes, &config, &mut findings)?;
let summary = audit_configuration(&config_bytes, &config, &mut findings)?;
for f in findings.iter() {
    // f.kind.severity(): Error | Warning | Review | Info; f.kind.code(); f.offset
}
```

See `examples/audit_descriptors.rs` for a complete host-side program.

## What is checked

Structure (Severity `Error` unless noted): `bLength < 2`, `bLength` past the
end, descriptors shorter than standard (longer: `Info`), descriptors that do
not belong in a configuration, `wTotalLength` vs supplied length (shorter:
`Warning`), `bNumInterfaces` vs distinct interface numbers, `bNumEndpoints` vs
endpoints found, endpoint number 0, reserved address/attribute/`wMaxPacketSize`
bits, duplicate endpoint addresses (same alternate setting or different
interfaces; reuse across alternate settings of one interface is legal),
`wMaxPacketSize` per transfer type and speed (USB 2.0 §5.5–§5.8, Table 9-14),
`bInterval` ranges, `bcdUSB` BCD encoding and speed consistency,
`bMaxPacketSize0` per speed and the SuperSpeed exponent rule, zero
configurations, string indices above a caller-supplied maximum, interface
association range/first-interface consistency, alternate settings without a
default, configuration `bmAttributes` reserved bits and value 0.

Policy (Severity `Review`, advisory): keyboard (HID boot keyboard 3/1/1 or a
caller-designated interface) together with mass storage (0x08) or CDC
(0x02/0x0A) unless every involved interface matches the allowlist;
vendor-specific (0xFF) device/interface; DFU (0xFE/0x01); interface not in a
non-empty allowlist. Unassigned class codes are `Info`.

## Resource use (estimates, not measurements)

- `Findings<N>`: about `N × 32` bytes on 32-bit targets.
- Audit state: about 200 bytes of stack (two 256-bit sets, 32-entry endpoint
  table, counters).
- Work: linear in the input length; allowlist scans are linear in the
  allowlist length per interface.

## Limitations and unsupported cases

- Speed-dependent checks need the caller to supply the observed bus speed.
- Non-boot HID keyboards are only detected when the caller designates their
  interface numbers (e.g. from `embedded-sec-hid-descriptor-inspect`).
- String contents, BOS device capabilities, SuperSpeed companion descriptor
  semantics and class-specific descriptor contents are not decoded.
- A device can present different descriptors to different hosts or at
  different times; a clean audit is not evidence that a device is benign.
- Rules follow USB 2.0 wording (e.g. full/low-speed interrupt `bInterval`
  1..=255); stricter USB 1.1 low-speed rules are not applied.

## Reused crates vs. new code

All code is new, written from the USB 2.0 specification, the Interface
Association Descriptor ECN, USB DFU 1.1 and the USB-IF class code list. The
closest existing crate, `universal_serial_bus_host` 0.2.0 (MIT OR
Apache-2.0, `no_std`), requires Rust 1.85 / edition 2024 and refuses at the
first problem rather than collecting audit findings; see `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
