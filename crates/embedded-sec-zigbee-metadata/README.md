# embedded-sec-zigbee-metadata

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Offline, key-free validation of public IEEE 802.15.4 MAC and Zigbee NWK/APS
frame metadata for **authorized** defensive assessments. Frames are captured
elsewhere by a receive-only sniffer and supplied as bytes; this crate decodes
the cleartext headers (frame control, sequence number, addressing with the
2003/2006 and 2015 PAN ID rules, auxiliary security header metadata, FCS,
beacon superframe and Zigbee beacon payload, NWK header and NWK security
header, APS header) and reports typed findings under an explicit policy:
unsecured NWK traffic, APS without security when required, reserved/unknown
frame versions and addressing modes, frame counters that did not increase per
source (bounded table; possible replay *or* state loss), beacons advertising
permit-join, malformed lengths. It never decrypts, verifies MICs or accepts keys.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD (acquisition: EXTERNAL_HARDWARE) |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**Hardware note.** The ESP32-S3 has no IEEE 802.15.4 radio. Capture requires an
external transceiver (for example an nRF52840, CC2652 or ESP32-H2/C6 running
receive-only sniffer firmware) connected over UART/SPI/USB, or an offline
capture file. That adapter is out of scope for this package.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved (no allocation is used) |
| `std` | no | implies `alloc`; reserved |
| `ieee802154-bridge` | no | `ieee802154_bridge::cross_check_header`: differential MHR comparison against the `ieee802154` 0.6.x crate (0BSD) for 2003/2006 frames |

## Example

```rust,ignore
use embedded_sec_zigbee_metadata::{Analyzer, FcsMode, FindingCode, Policy};

let mut policy = Policy::new();
policy.require_aps_security = true;
let mut analyzer = Analyzer::<32>::new(policy);
let report = analyzer.analyze(&psdu, FcsMode::Present);
if report.findings.contains(FindingCode::NwkUnsecured) {
    // network-layer security not applied to this frame
}
```

Lower-level parsers: `parse_mac_frame`, `parse_beacon`, `parse_nwk_frame`,
`parse_aps_frame`, `crc16_kermit`.

## Resource use (estimates, not measurements)

- No heap, no recursion, no global state.
- `Analyzer<N>`: two `CounterTable<N>`; roughly 32 bytes per entry on a 32-bit
  target, so about `64 × N` bytes plus ~16 bytes (e.g. N = 32 → ~2 KiB).
- `Report`: a few hundred bytes on the stack (eight findings plus decoded
  header metadata).
- Work per frame: linear in the frame length plus `O(N)` table lookups; header
  IE skipping is capped at 16 IEs.

## Limitations and unsupported cases

- No decryption, no MIC verification, no key handling (by design).
- 802.15.4-2015 multipurpose, fragment and extended frame types are classified
  only. Header IEs are length-skipped; payload IEs are not parsed; enhanced
  beacons are not decoded.
- 802.15.4-2003 MAC security material is not decoded (`Legacy2003`).
- In 2003/2006 frames the sequence number suppression and IE present bits are
  reserved and ignored.
- Inter-PAN NWK frames are classified; inter-PAN APS is not decoded. ZCL/ZDO
  payloads are not decoded.
- NWK decoding assumes Zigbee; disable `Policy::decode_nwk` for 6LoWPAN/Thread.
- Counter findings from a single passive observer are advisory (missed frames,
  key changes, device resets, multiple sniffers).
- Zigbee specification section numbers refer to 05-3474 revision 21 and should
  be re-confirmed against the revision in use.

## Reused crates vs. new code

- New: all parsing, FCS, counter tracking and policy logic (independently
  written from IEEE 802.15.4-2006/2015 and Zigbee 05-3474 section references).
- Optional reuse: `ieee802154` (rust-iot) only as a differential cross-check;
  it rejects reserved code points with errors, ignores IEs and has no Zigbee
  layers or findings, so it is not used for analysis. See
  `THIRD_PARTY_NOTICES.md` and `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
