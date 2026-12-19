# embedded-sec-lora-metadata

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Offline, key-free validation of public LoRaWAN PHYPayload metadata for
**authorized** operators and assessors. A PHYPayload captured by a gateway or
an external LoRa receiver is decoded (MHDR, FHDR with DevAddr/FCtrl/FCnt/FOpts,
FPort, MIC presence, join-request identifiers, join-accept and rejoin lengths,
cleartext LoRaWAN 1.0.x FOpts MAC commands) and evaluated under an explicit
policy: MAC commands in FOpts together with FPort 0, frame counters that did
not increase per DevAddr (possible replay *or* device counter reset), DevNonce
reuse per DevEUI, unknown major version, MACPayload above the caller's regional
maximum, proprietary/RFU message types, RFU FPorts, unknown or truncated MAC
commands. It never verifies MICs, decrypts or accepts keys.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (acquisition: EXTERNAL_HARDWARE) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**Hardware note.** The ESP32-S3 has no LoRa / sub-GHz radio. Capture requires
an external SX126x/SX127x-class receiver (SPI) or a gateway/packet-forwarder
feed. That adapter is out of scope for this package.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved (no allocation is used) |
| `std` | no | implies `alloc`; reserved |

## Example

```rust,ignore
use embedded_sec_lora_metadata::{Analyzer, FindingCode, LorawanVersion, Policy};

let mut policy = Policy::new();
policy.version = LorawanVersion::V1_0;
policy.max_mac_payload_len = Some(59); // from Regional Parameters for the DR in use
let mut analyzer = Analyzer::<64, 32, 8>::new(policy);
let report = analyzer.analyze(&phy_payload);
for finding in report.findings.iter() {
    // finding.code, finding.severity, finding.class, finding.evidence
}
```

Lower-level: `parse_phy_payload(bytes, version)`, `mac_commands(fopts, direction)`.

## Resource use (estimates, not measurements)

- No heap, no recursion, no global state; `Report` borrows the input.
- `Analyzer<D, E, W>` ≈ `16 × D + (2 × W + 32) × E` bytes plus the policy
  (e.g. D = 64, E = 32, W = 8 → ~2.6 KiB).
- Work per message: linear in its length (≤ 15 MAC commands) plus `O(D)` or
  `O(E × W)` table lookups.

## Limitations and unsupported cases

- No MIC verification, decryption or key handling (by design). FRMPayload,
  join-accept and LoRaWAN 1.1 FOpts are opaque.
- MAC commands in FRMPayload (FPort 0) are encrypted and not parsed; the
  iterator can be applied by an authorized caller to bytes they decrypted
  elsewhere.
- LoRaWAN 1.1-only and Class B MAC commands are `Unknown` (iteration stops).
  Proprietary commands consume the rest of FOpts (assumption).
- FCnt is the 16-bit over-the-air value; the 32-bit counter is not
  reconstructed. A jump larger than `max_fcnt_gap` is ambiguous with 16-bit
  rollover and reported as `FrameCounterGap` (Info).
- Regional parameters are not modelled; the caller supplies `M`.
- DevNonce monotonicity (1.0.4/1.1) is not checked; only reuse within the
  window is.
- Findings from one observer are advisory (missed frames, multiple gateways).

## Reused crates vs. new code

All code is new, written from the LoRaWAN L2 1.0.4 (and 1.1) section
references. The `lorawan` crate (lora-rs, MIT, `no_std`) was evaluated: its
parse entry point requires a crypto factory and a mutable buffer and refuses
proprietary/RFU message types, so a bridge would add crypto types to a
key-free crate without adding needed fields. See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
