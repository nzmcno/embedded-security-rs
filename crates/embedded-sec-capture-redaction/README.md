# embedded-sec-capture-redaction

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Removes identifiers and payloads from captured frames before they leave a
device or are shared from an offline dataset. Works in place over a
caller-owned `&mut [u8]`, without heap, with bounded hand-written header
walking (Ethernet II + 802.1Q/802.1ad, ARP, IPv4, IPv6, TCP, UDP, IEEE 802.11
with optional radiotap), and never panics on malformed input: anything it cannot
classify is truncated, zeroed or dropped per policy — never kept. Intended for
authorized assessment, diagnostics and privacy-preserving export.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, unverified) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `pseudonymize` | no | `PseudonymKey`, `Redactor::with_key`: keyed HMAC-SHA256 pseudonyms (RustCrypto `hmac` 0.12, `sha2` 0.10, `zeroize` <1.9) |
| `alloc` | no | no API difference (parity with other packages) |
| `std` | no | implies `alloc` |

## Policy

| Field | Options | Strict default |
|---|---|---|
| `mac` | `Keep`, `ZeroAll`, `KeepOui`, `Pseudonymize` | `ZeroAll` |
| `preserve_mac_flag_bits` | keep I/G + U/L bits when zeroing | `true` |
| `ipv4`, `ipv6` | `Keep`, `MaskToPrefix(n)`, `Pseudonymize { keep_prefix }` | `MaskToPrefix(0)` |
| `payload` | `Keep`, `Zero`, `Truncate` | `Truncate` |
| `unparsed` | `Truncate`, `Zero`, `Drop` | `Truncate` |
| `recompute_ipv4_checksum` | bool | `true` |
| `zero_udp_checksum_ipv4` | bool | `true` |

Presets: `RedactionPolicy::strict()`, `network_prefixes()` (OUI, /24, /48),
`pseudonymous()` (needs a key; otherwise falls back to zeroing and counts it).

## Example

```rust,ignore
use embedded_sec_capture_redaction::{PayloadAction, RedactionPolicy, Redactor};

let mut policy = RedactionPolicy::network_prefixes();
policy.payload = PayloadAction::Zero;
let redactor = Redactor::new(policy);

let report = redactor.ethernet(&mut frame);   // or ieee80211 / radiotap / raw_ip
export(&frame[..report.new_len]);
if let Some(u) = report.unparsed {
    log_metadata(u.layer, u.reason, u.offset); // offsets and counts only
}
```

Keyed pseudonyms (feature `pseudonymize`):

```rust,ignore
use embedded_sec_capture_redaction::{PseudonymKey, RedactionPolicy, Redactor};

let key = PseudonymKey::new(secret_32_bytes);  // from a CSPRNG, per dataset
let redactor = Redactor::with_key(RedactionPolicy::pseudonymous(), &key);
```

See `examples/redact_frame.rs`.

## Checksums and lengths

Masking addresses invalidates the IPv4 header checksum and TCP/UDP checksums
(their pseudo-header contains the addresses). The crate can recompute the IPv4
header checksum (RFC 1071 ones'-complement sum) and zero the UDP checksum over
IPv4 (meaning "no checksum", RFC 768). It never recomputes TCP/UDP checksums and
never zeroes UDP checksums over IPv6 (mandatory, RFC 8200 §8.1). Truncation
does not rewrite IP total length, IPv6 payload length or UDP length; when
writing pcap, store the pre-redaction length as the original length.

## Resource use (estimates, not measurements)

- No heap. `Redactor` ≈ 12 bytes policy + one pointer.
- Stack per call: small constant (header copies ≤ 40 bytes, a 60-byte buffer
  for checksum computation); with `pseudonymize`, one HMAC-SHA256 state
  (estimated 200–300 bytes).
- Work: O(frame length) for zeroing; header walking is constant-bounded
  (≤ 2 VLAN tags, ≤ 4 IPv6 extension headers).

## Limitations and unsupported cases

- Treated as unparsed (fallback applies): unknown EtherTypes, 802.3/LLC
  frames, ICMP/ICMPv6 and other IP protocols, non-first fragments, IPv6
  Routing/Destination Options/AH/ESP headers, more than 2 VLAN tags or 4 IPv6
  extension headers, 802.11 A-MSDU bodies, non-RFC 1042 LLC, extension
  (type 3) frames, unknown control subtypes, protocol version ≠ 0, radiotap
  version ≠ 0.
- Payloads are not inspected: with `PayloadAction::Keep`, identifiers inside
  payloads (DNS names, HTTP headers, DHCP options) and 802.11 management bodies
  (SSIDs, vendor elements) remain.
- Radiotap headers are kept verbatim; TCP options (e.g. timestamps), VLAN IDs,
  ports, TTL/hop limit and packet sizes are kept and can aid fingerprinting.
- The broadcast MAC `ff:ff:ff:ff:ff:ff` is never modified; other multicast
  addresses are masked.
- `KeepOui` on a randomized (locally administered) MAC keeps three random bytes.
- Keyed pseudonyms are linkable within a dataset by design; with the key, the
  small MAC/IPv4 spaces can be enumerated. Pseudonymised host bits are not
  prefix-preserving and may land in special ranges (e.g. broadcast-looking IPv4).
- 802.11 FCS (if present) becomes invalid; it is treated as payload.

## Reused crates vs. new code

- Reused: RustCrypto `hmac`, `sha2`, `zeroize` (optional).
- New: header walking, masking, policy, report, IPv4 header checksum.
  Existing crates (`pcap-anon` 0.1.1 CLI, `crypto-pan` 0.1.0, `etherparse`)
  do not offer in-place, policy-driven, no_std frame redaction with conservative
  fallback; see `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
