# embedded-sec-matter-onboarding-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the onboarding codes of a Matter device before it ships. Give it the text of the QR code (`MT:…`) or the 11- or 21-digit manual pairing code, and it reports test credentials left in production, invalid passcodes, reserved field values, malformed Base-38 and wrong check digits. Every finding has a stable code and a severity. It is meant for device makers who audit their own labels during manufacturing. It performs no radio or network I/O and does not commission devices.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## The passcode stays inside

The passcode is the shared secret of Matter commissioning. The crate decodes it and answers three questions about it: is it on the specification's invalid list, is it out of range, and is it the SDK's test default. It has no function that returns the passcode, compares it with a value you supply, or decodes Base-38 for you. `Debug`, `Display`, errors and findings never contain the passcode, the code digits or the Base-38 text.

Two things remain your responsibility:

- The input text contains the passcode. Do not log it next to the findings.
- `MOB-PASSCODE-TEST` tells a reader that the unit uses the publicly documented test passcode, and `MOB-PASSCODE-DISALLOWED` that it uses one of twelve. The getters narrow the latter further: a listed passcode that is also out of range is one of two. Treat such units as compromised.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_matter_onboarding_audit::{audit_qr_text, Policy, Severity};

// Public example code from the Matter SDK documentation.
let findings = audit_qr_text::<16>("MT:-24J0AFN00KA0648G00", &Policy::production());

assert_eq!(findings.highest_severity(), Some(Severity::High));
for finding in findings.iter() {
    // "[high] MOB-PASSCODE-TEST (payload 0): passcode is the Matter SDK test default"
    let _ = finding;
}
```

`examples/audit_label.rs` audits both codes of a label under both policies.

## API

- `audit_qr_text`, `audit_manual_text`: decode and audit in one step. Decoding errors become findings.
- `parse_qr`, `parse_qr_payloads` (several payloads joined with `*`), `parse_manual_code`: decode to `QrPayload` or `ManualCode`, whose getters cover every field except the passcode. A payload or code of an unknown format version is an error.
- `audit_qr`, `audit_manual`: audit a decoded value.
- `Policy::production()` and `Policy::development()`; `with_known_discovery` sets which discovery bits count as defined.
- `Findings<N>`: at most `N` findings, plus a count of dropped ones. One payload yields at most 9.

## Findings

| Code | Severity | When |
|---|---|---|
| `MOB-QR-PADDING` | Medium | padding bits are not zero |
| `MOB-QR-CONCATENATED` | Info | the QR text holds several payloads |
| `MOB-PASSCODE-DISALLOWED` | High | passcode is on the specification's invalid list |
| `MOB-PASSCODE-RANGE` | High | passcode exceeds 99999998 and is not on that list |
| `MOB-PASSCODE-TEST` | High; Info in development | SDK test passcode |
| `MOB-DISCRIMINATOR-TEST` | Low; Info in development | SDK test discriminator, 3840 (QR only) |
| `MOB-VID-TEST` | High; not reported in development | Vendor ID 0xFFF1–0xFFF4 |
| `MOB-VID-UNSPECIFIED` | Medium | Vendor ID 0 |
| `MOB-VID-RESERVED` | High | Vendor ID 0xFFF5–0xFFFF |
| `MOB-PID-ZERO` | High | Product ID 0 with a Vendor ID |
| `MOB-FLOW-RESERVED` | High | commissioning flow 3 |
| `MOB-DISCOVERY-RESERVED` | Medium | discovery bits outside the known set |
| `MOB-DISCOVERY-NONE` | Low | no discovery bit set (own plausibility check) |
| `MOB-TLV-PRESENT` | Info | optional TLV data present; it may hold a serial number |
| `MOB-TLV-FRAMING` | Low | TLV data is not framed as an anonymous structure |
| `MOB-E-…` | High | the text could not be decoded, e.g. `MOB-E-CHECK-DIGIT`, `MOB-E-BASE38-CHAR`, `MOB-E-QR-VERSION` |

A random discriminator is 3840 once in 4096 units, so a single `MOB-DISCRIMINATOR-TEST` proves nothing. Many of them in one batch do.

## Resource use (estimates, not measurements)

On a 32-bit target: `QrPayload` about 24 bytes, `ManualCode` about 12 bytes, `Findings<16>` about 270 bytes. No heap and no recursion. Work is linear in the text length, which is limited to 4296 bytes for QR texts and 64 bytes for manual codes.

## Limitations and unsupported cases

- Rules follow Matter Core 1.0, plus the discovery bits of connectedhomeip v1.6.1.0. The text of later specification versions was not consulted. For the 1.0 bits only, use `DiscoveryCapabilities::MATTER_1_0`.
- TLV elements are not parsed. Only presence, length and the outer bytes are checked.
- The two codes of one label are not compared with each other. Such a comparison would let a caller test passcode guesses. Compare Vendor ID, Product ID and discriminator through the getters.
- Duplicate or predictable passcodes across a batch are not detected.
- Manual codes hold only four discriminator bits, so the test discriminator cannot be recognised there.
- Internal copies of the passcode are not zeroized.

## Reused crates vs. new code

No runtime dependencies. `rs-matter-pairing`, `matter-commissioning` and `matter_setup_code` parse these codes too, but they expose the passcode, need a newer compiler than this repository's 1.81 floor, and report no audit findings. See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
