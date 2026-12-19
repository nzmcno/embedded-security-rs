# Specification: embedded-sec-protocol-identify

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-20.md`) |
| Validation | NOT_RUN |
| Owner | agent-20 |

## Problem

Given the first bytes of a TCP stream or a UDP datagram (supplied data from an
authorized sensor or fixture), plus optionally the transport and a port hint,
report which supported protocol the bytes *demonstrably* belong to, with a
confidence level and the exact rule and byte range that matched. Unknown data
must be reported as `Unknown`; a port number alone is never evidence.
Must run without heap on ESP32-S3-class devices and be deterministic.

## Non-goals

- Full protocol parsing or validation (other packages: `dns-observation`,
  `dhcp-observation`, `tls-policy`, `mqtt-policy`, ...).
- Machine-learning or statistical traffic classification; entropy guesses.
- Identifying encrypted application protocols inside TLS/QUIC.
- Reassembly of TCP streams; the caller supplies the first bytes in order.
- Port-based identification. Ports only annotate (`port_hint_consistent`).
- SMB1, SMB3 transform/compression headers, BOOTP without the DHCP magic
  cookie, DNS over TCP (length-prefixed), QUIC versions other than 1, TURN
  ChannelData, SSDP *responses* (they identify as HTTP/1), SSH servers that send
  pre-banner lines (RFC 4253 §4.2 permits them; only offset 0 is checked).

## Evidence of gap

Checked 2026-12-19 via the crates.io API and the docs.rs source view.

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `guess` | 0.2.1 | https://crates.io/crates/guess | MIT | no `no_std` attribute; deps `bytes`, `rustls` (default `classify` feature), `Vec`/`String` in API | Only TLS/HTTP1/HTTP2/QUIC/DNS; no confidence or evidence; std |
| `huginn-net` | 2.2.2 | https://crates.io/crates/huginn-net | MIT OR Apache-2.0 | deps `pnet`, `pcap-file`, `tracing`, `ttl_cache` | Passive OS/TLS fingerprinting (p0f/JA4), not protocol identification; std |
| `paccel` | 0.4.1 | https://crates.io/crates/paccel | Apache-2.0 | no `no_std` attribute in `src/lib.rs` | Packet parsing engine for pcap/live capture; not a bounded first-bytes identifier |
| `sni-sniff` | 0.1.0 | https://crates.io/crates/sni-sniff | (not inspected) | not inspected | Extracts SNI only |
| nDPI (C, LGPL-3.0) | — | https://github.com/ntop/nDPI | LGPL-3.0 | C library | Copyleft; not usable or copied here |

Search queries run: `snmp` (unrelated), `protocol detection`, `protocol identify`,
`protocol sniff`, `protocol classifier`, `traffic classification`, `ndpi`,
`dpi`, `protocol fingerprint`, `tls client hello peek`. Negative results are not
proof that no suitable crate exists.

Decision: **CREATE** a zero-dependency, table-driven set of documented byte
matchers with an aggregator.

## Public API (sketch)

```rust,ignore
pub enum Transport { Tcp, Udp }
pub struct Input<'a>;  // Input::new(payload).with_transport(Transport::Tcp).with_port_hint(443)
pub enum Protocol { Tls, Ssh, Http1, Http2, Dns, Mqtt, ModbusTcp, Coap, Ntp, Ssdp, Smb2, Rdp, Dhcp, Stun, Quic }
pub enum Confidence { Low, Medium, High, Certain }   // Ord: Low < ... < Certain
pub struct Evidence { pub rule: &'static str, pub start: usize, pub end: usize, pub value: Option<u32> }
pub struct Match { pub protocol, pub confidence, pub evidence, pub port_hint_consistent: Option<bool> }
pub struct MatcherSet;  // ALL, NONE, with(p), without(p), contains(p)
pub struct Config { pub enabled: MatcherSet }
pub fn check(Protocol, &Input) -> Option<Match>;          // one matcher (None = NoMatch)
pub fn identify(&Input, &Config) -> Identification;        // ranked, bounded (MAX_CANDIDATES = 4)
pub struct Identification;  // is_unknown(), best(), candidates(), omitted(), port_hint()
```

## Input/output formats — matcher rules (paraphrased; confidence)

| Protocol | Transport | Rule | Confidence |
|---|---|---|---|
| TLS | TCP | RFC 8446 §5.1 / RFC 5246 §6.2.1 record: type 20–23, version 0x0300–0x0304, 1 ≤ length ≤ 2^14+2048; CCS length 1, alert length 2 | Medium |
| TLS | TCP | plus handshake type 1 (ClientHello), handshake length ≥ 38, legacy_version 0x0300–0x0303 (RFC 8446 §4.1.2) | High |
| SSH | TCP | RFC 4253 §4.2 `SSH-2.0-` / `SSH-1.99-` + ≥1 softwareversion char (printable, no `-`) | Certain (prefix only: High) |
| HTTP/1 | TCP | RFC 9112 §3 request-line: known method SP target SP `HTTP/1.` DIGIT | High |
| HTTP/1 | TCP | RFC 9112 §4 status-line: `HTTP/1.0 `/`HTTP/1.1 ` + 3-digit status (1xx–5xx) | High (truncated status: Medium) |
| HTTP/2 | TCP | RFC 9113 §3.4 24-byte connection preface | Certain (≥14-byte prefix: High) |
| DNS | UDP | RFC 1035 §4.1 header plausibility: QDCOUNT 1, opcode ∈ {0,2,4,5}, Z=0, query sanity, counts ≤ 64, a complete uncompressed question with class IN/CH/HS/ANY | Medium |
| MQTT | TCP | MQTT 3.1.1 §3.1 / 5.0 §3.1 CONNECT: 0x10, remaining length ≥ 10 (≤4-byte varint), name `MQTT` (level 4/5) or `MQIsdp` (level 3), reserved flag 0, will-flag consistency | High |
| Modbus/TCP | TCP | MBAP (Modbus Messaging on TCP/IP Implementation Guide V1.0b §3.1.3): protocol id 0, 2 ≤ length ≤ 254, public function code (or exception with length 3) | Medium |
| CoAP | UDP | RFC 7252 §3: version 1, TKL ≤ 8, code class 0/2/4/5 (method detail ≤ 7), empty message exactly 4 bytes | Low |
| NTP | UDP | RFC 5905 §7.3: ≥ 48 bytes, version 3/4, mode 1–5, stratum ≤ 16 | Low |
| SSDP | UDP | UPnP Device Architecture 2.0 §1: `M-SEARCH * HTTP/1.1\r\n` or `NOTIFY * HTTP/1.1\r\n` | High |
| SMB2 | TCP | MS-SMB2 §2.1 Direct TCP header (0x00 + 24-bit length ≥ 64) + §2.2.1 ProtocolId 0xFE 'S' 'M' 'B', StructureSize 64 (LE), command (offset 16) ≤ 0x12 | High |
| RDP | TCP | RFC 1006 §6 TPKT (3, 0, length) + X.224 CR (0xE0, dst-ref 0) / CC (0xD0), LI+5 = TPKT length, class 0 | Low (shared with other ISO transport users) |
| RDP | TCP | plus `Cookie: mstshash=` or RDP_NEG_REQ/RSP/FAILURE trailer (MS-RDPBCGR §2.2.1.1/§2.2.1.2) | High |
| DHCP | UDP | RFC 2131 §2: op 1/2, htype ≠ 0, hlen ≤ 16, hops ≤ 16, magic cookie 99.130.83.99 at offset 236 (RFC 2132 §2) | High |
| STUN | UDP/TCP | RFC 8489 §5: top two bits 0, length multiple of 4, magic cookie 0x2112A442, ≥ 20 bytes | High |
| QUIC | UDP | RFC 9000 §17.2 long header: form+fixed bits, version 0x00000001, DCID/SCID length ≤ 20 | Medium |

`Evidence.value` meaning per protocol is documented in `docs/design.md`.

## Invariants

- Deterministic: same input and config → same output.
- `check(p, input)` is `None` when the transport is known and the protocol is
  not defined over it. Unknown transport runs every matcher.
- Ports never create a match; they only set `port_hint_consistent`.
- Ranking: confidence descending, then `port_hint_consistent == Some(true)`
  first, then table order. At most `MAX_CANDIDATES` (4) returned; extra
  matches counted in `omitted()`.
- For every match, `evidence.start <= evidence.end <= payload.len()`.
- No allocation, no panics, no `unsafe`; every scan bounded (HTTP target ≤ 2048
  bytes, SSH software version ≤ 253 bytes, DNS name ≤ 255 bytes).

## Resource limits

Stack: one `[Option<Match>; 15]` scratch array (~15 × 56 bytes, estimate) plus
the `Identification` (~4 × 56 bytes). Work: O(15 × small constant), each matcher
reads at most ~2.1 KiB of input.

## Error model

No fallible operations: every input yields an `Identification` (possibly
`Unknown`).

## Dependencies / features

None (dev: `proptest`). Features `alloc`/`std`: reserved, no effect.

## Licensing rationale

Independently authored from the cited RFCs, MS-SMB2/MS-RDPBCGR open
specifications, MQTT OASIS standards, Modbus.org implementation guide and UPnP
Device Architecture (cited and paraphrased). No nDPI/Wireshark (GPL/LGPL) code
consulted or copied.

## Threat model

Adversarial payloads crafted to cause panics (short buffers, huge declared
lengths, long tokens) → bounded `get`-based reads. Adversarial payloads crafted
to be mis-identified → the library reports *evidence*, never authorisation;
callers must not make access-control decisions from a `Low`/`Medium` match.
Payload content is never stored beyond the borrowed `Input`, whose `Debug`
prints only the length.

## Synthetic examples

Hand-written vectors in `tests/identify.rs`: TLS 1.3 ClientHello prefix, SSH
banner `SSH-2.0-ExampleSSH_1.0`, `GET / HTTP/1.1`, HTTP/2 preface, DNS query for
`example.com` A IN, MQTT 3.1.1 CONNECT, Modbus read holding registers, CoAP GET,
NTPv4 client request, SSDP M-SEARCH, SMB2 NEGOTIATE header, RDP X.224 CR with
RDP_NEG_REQ, DHCPDISCOVER skeleton, STUN Binding request, QUIC v1 Initial prefix.

## Acceptance cases

1. Each synthetic vector identifies its protocol with the documented confidence.
2. Wrong transport → that protocol not reported.
3. Empty payload with port 443 → `Unknown`, `port_hint() == Some(443)`.
4. All-zero, all-0xFF and plain ASCII prose payloads → `Unknown`.
5. Disabled matcher is never reported.
6. TPKT/X.224 CR without RDP markers → RDP `Low` only.
7. Property: arbitrary payload/transport/port never panics; candidates sorted by
   confidence; evidence ranges within the payload.

## Validation status

NOT_RUN.
