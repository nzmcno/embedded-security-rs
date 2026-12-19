# embedded-sec-protocol-identify

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Identifies supported protocols from the first bytes of a *supplied* TCP stream
or UDP datagram (from an authorized sensor or a fixture) — without guessing.
Each table-driven matcher implements a documented, cited byte-level rule and
reports a confidence (`Certain`/`High`/`Medium`/`Low`) plus evidence: the rule,
the decisive byte range and one decoded field. Data no matcher recognises is
`Unknown`. A port number is never evidence: it is only echoed and used to note
whether it is consistent with a match. Zero dependencies, no heap.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, currently no effect |
| `std` | no | implies `alloc`; reserved, currently no effect |

## Example

```rust,ignore
use embedded_sec_protocol_identify::{check, identify, Config, Input, MatcherSet, Protocol, Transport};

let input = Input::new(payload).with_transport(Transport::Tcp).with_port_hint(8443);
let id = identify(&input, &Config::DEFAULT);
match id.best() {
    None => { /* Unknown; id.port_hint() == Some(8443) */ }
    Some(m) => {
        // m.protocol, m.confidence, m.evidence.rule, m.evidence.start..m.evidence.end,
        // m.evidence.value, m.port_hint_consistent
    }
}

// Only some matchers:
let config = Config::new(MatcherSet::ALL.without(Protocol::Coap).without(Protocol::Ntp));
// One matcher:
let tls = check(Protocol::Tls, &input);
```

See `examples/classify.rs`.

## Matchers

| Protocol | Transport | Confidence | Rule (paraphrased) |
|---|---|---|---|
| TLS | TCP | High / Medium | record type 20–23, version 0x0300–0x0304, length 1..=18432 (+ CCS/alert sizes); High with ClientHello (type 1, length ≥ 38, legacy_version ≤ 0x0303) — RFC 8446 §5.1, §4.1.2 |
| SSH | TCP | Certain / High | `SSH-2.0-` or `SSH-1.99-` + softwareversion chars (High if truncated after prefix) — RFC 4253 §4.2 |
| HTTP/1 | TCP | High / Medium | request-line with known method and `HTTP/1.x`; status-line `HTTP/1.0 `/`HTTP/1.1 ` + 3 digits (Medium if truncated) — RFC 9112 §3, §4 |
| HTTP/2 | TCP | Certain / High | full 24-byte preface (High for a ≥14-byte prefix) — RFC 9113 §3.4 |
| DNS | UDP | Medium | header plausibility + complete first question — RFC 1035 §4.1 |
| MQTT | TCP | High | CONNECT, protocol name/level, flag consistency — MQTT 3.1.1 §3.1, 5.0 §3.1 |
| Modbus/TCP | TCP | Medium | MBAP protocol id 0, length 2..=254, public function code — Modbus TCP guide §3.1.3 |
| CoAP | UDP | Low | version 1, TKL ≤ 8, code class 0/2/4/5 — RFC 7252 §3 |
| NTP | UDP | Low | ≥ 48 bytes, version 3/4, mode 1–5, stratum ≤ 16 — RFC 5905 §7.3 |
| SSDP | UDP | High | `M-SEARCH * HTTP/1.1` / `NOTIFY * HTTP/1.1` — UPnP DA 2.0 §1 |
| SMB2 | TCP | High | Direct TCP header + `FE 'SMB'`, StructureSize 64, command ≤ 0x12 — MS-SMB2 §2.1, §2.2.1 |
| RDP | TCP | High / Low | TPKT + X.224 CR/CC; High only with `Cookie: mstshash=` or RDP negotiation structure — RFC 1006 §6, MS-RDPBCGR §2.2.1.1 |
| DHCP | UDP | High | op 1/2, sane hlen/hops, magic cookie at 236 — RFC 2131 §2, RFC 2132 §2 |
| STUN | UDP, TCP | High | top bits 00, length % 4 = 0, magic cookie 0x2112A442 — RFC 8489 §5 |
| QUIC | UDP | Medium | long header, fixed bit, version 1, CID lengths ≤ 20 — RFC 9000 §17.2 |

Low/Medium matches are evidence, not proof; do not make access-control
decisions from them.

## Resource use (estimates, not measurements)

- No heap. `identify` uses a `[Option<Match>; 15]` scratch array (~15 × 56
  bytes) plus the returned `Identification` (~4 × 56 bytes).
- Work: 15 matchers, each reading a bounded prefix (largest: HTTP request
  target ≤ 2048 bytes, DHCP 240 bytes, DNS name ≤ 255 bytes, SSH ≤ 253 bytes).

## Limitations and unsupported cases

- Only the start of the payload is examined; no stream reassembly.
- Not identified: SMB1, SMB3 transform/compression headers, BOOTP without the
  DHCP cookie, DNS over TCP, QUIC versions other than 1 (incl. version
  negotiation), TURN ChannelData, SSDP responses (they appear as HTTP/1), SSH
  servers that send lines before the identification string, HTTP methods not
  in the list (e.g. WebDAV), Modbus user-defined function codes.
- Coincidental Low matches are possible for arbitrary data (e.g. an SSH banner
  without a transport also satisfies the weak CoAP rule; it ranks below SSH).
  Supplying the transport removes cross-transport coincidences.
- Evidence values are protocol-specific; see `docs/design.md`.

## Reused crates vs. new code

All new code; no runtime dependencies. Existing crates (`guess`,
`huginn-net`, `paccel`) are std-based, cover fewer protocols or solve a
different problem, and nDPI is LGPL C; see
`../../specifications/protocol-identify.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
