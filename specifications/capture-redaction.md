# Specification: embedded-sec-capture-redaction

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-04 |
| Date | 2026-12-19 |

## Problem

Before a frame captured during an authorized assessment leaves the device (or is
shared from an offline dataset), identifiers (MAC and IP addresses) and payloads
must be removed or pseudonymised according to an explicit policy. On a
microcontroller this must happen in place over the caller's frame buffer, with no
heap, bounded work and no panics on malformed frames, and the caller must get a
report of what was changed so the export can be audited.

## Non-goals

- Prefix-preserving anonymisation schemes such as Crypto-PAn (the keyed mode here
  keeps a configurable prefix verbatim and pseudonymises the remaining bits; it is
  not prefix-preserving for the pseudonymised part).
- Deep inspection of application payloads (DNS names, HTTP headers, 802.11
  information elements such as SSIDs). Payloads are kept, zeroed or truncated as a
  whole.
- Re-computing TCP/UDP checksums or rewriting IP/UDP length fields after
  truncation.
- Re-identification or reversal of pseudonyms.
- Capture file framing (see `capture-records`).

## Evidence of gap

Checked 2026-12-19 via the crates.io API. Negative results are not proof of
absence.

| Crate | Version | URL | License | no_std | What is missing |
|---|---|---|---|---|---|
| `pcap-anon` | 0.1.1 | https://crates.io/crates/pcap-anon (repo https://github.com/varunswaika/pcap-anon) | MIT | No: CLI, deps `clap`, `getrandom`, `aes 0.9`; rust-version 1.88 | File-level rewriting tool for hosts; no in-place frame API, no payload truncation policy, no 802.11. |
| `crypto-pan` | 0.1.0 | https://crates.io/crates/crypto-pan | Apache-2.0 | `std` feature exists but default-on; `aes 0.9`; rust-version 1.89 (> our 1.81 floor) | IP address mapping only; no frame walking, no MAC/802.11, no payload removal. Candidate for a future optional bridge. |
| `etherparse` | (not pinned) | https://docs.rs/etherparse | MIT OR Apache-2.0 | no_std parsing | Parser/serializer, not a redaction policy engine; we need mutable in-place masking with conservative fallback; a dependency is not justified for ~200 lines of bounded header walking. |
| `scrump-format-pcap` | 0.2.1 | https://crates.io/crates/scrump-format-pcap | Apache-2.0 | rust-version 1.89, `byteorder` | Secret scrubbing of whole files on hosts; not header-aware frame redaction. |

Decision: **CREATE**, zero mandatory dependencies; optional `pseudonymize`
feature reuses RustCrypto `hmac = "0.12"` + `sha2 = "0.10"` (both on `digest`
0.10; `hmac` 0.13 / `sha2` 0.11 require Rust 1.85 / 1.88, above the 1.81 floor —
repository MSRV rule in `standards/embedded.md`; local source checked:
`digest-0.10.7/src/mac.rs` `Mac::new_from_slice`, `update`, `finalize`,
`CtOutput::into_bytes`; `sha2-0.10.9`) and `zeroize = ">=1.6, <1.9"` (1.9
requires Rust 1.85).

Protocol references (cited, paraphrased):

- IEEE 802.3 Ethernet II header; IEEE 802.1Q tag (TPID 0x8100) and 802.1ad
  (TPID 0x88A8); IEEE EUI-48: I/G bit = bit 0 of the first octet, U/L bit = bit 1.
- RFC 826 (ARP), RFC 791 §3.1 (IPv4 header, IHL, fragment offset, options),
  RFC 1071 (Internet checksum), RFC 8200 §3–§4 (IPv6 header, Hop-by-Hop and
  Fragment headers) and §8.1 (UDP checksum mandatory over IPv6),
  RFC 768 (UDP, zero checksum = none over IPv4), RFC 9293 §3.1 (TCP data offset).
- IEEE 802.11-2020 §9.2.3/§9.2.4 (frame control, address fields, QoS control
  A-MSDU present bit, HT Control presence), §9.3 (control frame formats).
- Radiotap header (https://www.radiotap.org/): version 0, little-endian `it_len`.
- RFC 2104 (HMAC), FIPS 180-4 (SHA-256) — via RustCrypto, not reimplemented.

## Public API (sketch)

```rust,ignore
pub enum MacAction { Keep, ZeroAll, KeepOui, Pseudonymize }
pub enum IpAction { Keep, MaskToPrefix(u8), Pseudonymize { keep_prefix: u8 } }
pub enum PayloadAction { Keep, Zero, Truncate }
pub enum FallbackAction { Truncate, Zero, Drop }
pub struct RedactionPolicy { pub mac, pub preserve_mac_flag_bits, pub ipv4, pub ipv6,
    pub payload, pub unparsed, pub recompute_ipv4_checksum, pub zero_udp_checksum_ipv4 }
pub struct RedactionReport { original_len, new_len, macs_masked, ips_masked, bytes_zeroed,
    ipv4_checksums_recomputed, udp_checksums_zeroed, pseudonymize_fallbacks, unparsed }
pub struct Unparsed { pub layer: Layer, pub offset: usize, pub reason: UnparsedReason }
pub struct Redactor<'k>
impl Redactor<'static> { pub const fn new(policy) -> Self }
#[cfg(feature = "pseudonymize")] impl<'k> Redactor<'k> { pub fn with_key(policy, &'k PseudonymKey) }
impl Redactor<'_> {
    pub fn ethernet(&self, frame: &mut [u8]) -> RedactionReport;
    pub fn ieee80211(&self, frame: &mut [u8]) -> RedactionReport;
    pub fn radiotap(&self, frame: &mut [u8]) -> RedactionReport;
    pub fn raw_ip(&self, frame: &mut [u8]) -> RedactionReport;
}
pub fn ipv4_header_checksum(header: &[u8]) -> Option<u16>
```

## Input/output formats

Input: one frame in a caller-owned `&mut [u8]` (Ethernet II, IEEE 802.11 MAC
frame, radiotap + 802.11, or raw IPv4/IPv6). Output: the same buffer modified in
place; valid output is `&frame[..report.new_len]`.

## Invariants

- `report.new_len <= frame.len()`; never panics; work is O(frame length) with
  constant-bounded header walking (≤ 2 VLAN tags, ≤ 4 IPv6 extension headers).
- Every byte the walker could not classify is handled by `policy.unparsed`
  (never kept verbatim).
- All-ones (broadcast) MAC addresses are left unchanged; they identify nobody and
  keep frames analysable.
- Pseudonymised MACs have the U/L bit set (locally administered) and keep the I/G
  bit of the original.
- Without a key, `Pseudonymize` actions fall back to zeroing (counted in
  `pseudonymize_fallbacks`).

## Resource limits

No heap. `Redactor` ≈ 16 bytes + pointer (estimate). Stack: constant; with
`pseudonymize`, one HMAC-SHA256 state (~ 200–300 bytes, estimate, not measured).

## Error model

Redaction never fails: problems are reported in `RedactionReport::unparsed`
(`Layer`, byte offset, `UnparsedReason::{Truncated, Malformed, Unsupported}`)
and handled conservatively. `ipv4_header_checksum` returns `None` on an invalid
header slice.

## Dependencies / features

| Feature | Effect |
|---|---|
| `pseudonymize` | `PseudonymKey`, `Redactor::with_key`; deps `hmac 0.12`, `sha2 0.10`, `zeroize >=1.6,<1.9` (all `default-features = false`) |
| `alloc`, `std` | reserved for parity with other packages; no API difference |

## Licensing rationale

Independent implementation from IETF RFCs and IEEE clause references; no code
from tcpdump, Wireshark, tcprewrite or pktanon. MIT OR Apache-2.0.

## Threat model

- Adversarial frames (forged IHL, data offsets, VLAN stacks, extension header
  chains): bounded checked walking; failures become conservative fallback.
- Leakage paths considered: IPv4 options (Record Route/Timestamp carry
  addresses → zeroed to End-of-Option-List when IPv4 masking is on), ICMP error
  quoting of inner headers (ICMP treated as unparsed → fallback), non-first
  fragments, IPv6 Routing / Destination Options (treated as unparsed), 802.11
  A-MSDU subframe addresses (treated as unparsed), Ethernet padding (part of the
  payload region).
- Not covered: identifiers in payloads when `PayloadAction::Keep` is chosen,
  802.11 management bodies (SSIDs) when kept, timing/size side channels, TCP
  timestamps, VLAN IDs.
- Keyed pseudonyms are linkable within a dataset by design; key compromise allows
  dictionary reversal of the small MAC/IPv4 space. Keys are wiped on drop via
  `zeroize`; HMAC internal state is not.

## Synthetic examples

Ethernet/IPv4/UDP frame from 02:00:00:00:00:01 (192.0.2.1:5353) to
02:00:00:00:00:02 (198.51.100.7:53) with 4-byte payload; addresses from RFC 5737
documentation ranges and locally administered MACs only.

## Acceptance cases

Strict policy zeroes MACs (keeping I/G + U/L when requested), zeroes IPv4
addresses and truncates after the UDP header (new_len = 42); KeepOui; prefix
masks /0, /24, /32, /33 (clamped); IPv6 /48; VLAN and QinQ; ARP; TCP data offset
handling; IPv4 options zeroed; fragment and ICMP fallback; truncated frames of
every length 0..=N never panic and never grow; 802.11 data ToDS/FromDS
combinations (3 and 4 addresses), QoS, A-MSDU fallback, control ACK/RTS,
protected body; radiotap; checksum recomputation verified by re-summing to
0xFFFF; UDP checksum zeroed for IPv4 only; keyed pseudonymisation deterministic,
key-dependent, flag bits as specified; proptest never-panics.

## Validation status

NOT_RUN.
