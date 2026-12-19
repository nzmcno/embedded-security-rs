# Design

## Problem

Report which supported protocol the first bytes of a supplied TCP/UDP payload
demonstrably belong to, with confidence and evidence, deterministically and
without heap; report `Unknown` otherwise. Full specification:
`../../../specifications/protocol-identify.md`.

## Non-goals

Full parsing/validation, ML/statistical classification, identifying protocols
inside encryption, stream reassembly, port-based identification.

## Evidence of gap (links, date checked)

Checked 2026-12-19: `guess` 0.2.1 (std, rustls/bytes deps, 5 protocols, no
evidence), `huginn-net` 2.2.2 (p0f/JA4 fingerprinting, std), `paccel` 0.4.1
(packet engine, std), nDPI (LGPL-3.0 C). Negative search results are not proof
of absence.

## Public API

| Item | Role |
|---|---|
| `Input` | payload + optional `Transport` + optional port hint; `Debug` shows length only |
| `Protocol`, `Confidence`, `Transport` | value enums (`Confidence` is ordered) |
| `Evidence { rule, start, end, value }`, `Match` | result of one matcher |
| `check(Protocol, &Input) -> Option<Match>` | run one matcher (`None` = NoMatch) |
| `MatcherSet`, `Config` | enable/disable matchers |
| `identify(&Input, &Config) -> Identification` | ranked, bounded candidates |
| `Identification` | `is_unknown`, `best`, `candidates`, `get`, `len`, `omitted`, `port_hint` |

## Input/output formats

Matcher table (`src/matchers.rs`, `TABLE`): protocol, allowed transports,
IANA ports (annotation only), matcher function. Rules are listed in the README
and specification.

`Evidence::value` per protocol:

| Protocol | `value` |
|---|---|
| TLS | ClientHello `legacy_version` (High) or record version (Medium) |
| SSH | 200 for `SSH-2.0-`, 199 for `SSH-1.99-` |
| HTTP/1 | minor version digit (0 or 1) |
| HTTP/2 | `None` |
| DNS | QTYPE of the first question |
| MQTT | protocol level (3, 4 or 5) |
| Modbus/TCP | function code (with 0x80 bit for exceptions) |
| CoAP | code octet (class << 5 \| detail) |
| NTP | version (3 or 4) |
| SSDP | `None` |
| SMB2 | command |
| RDP | X.224 TPDU code (0xE0 CR, 0xD0 CC) |
| DHCP | BOOTP op (1 request, 2 reply) |
| STUN | message type |
| QUIC | version (1) |

Ranking: confidence descending; within a confidence, port-consistent matches
first; then table order. At most `MAX_CANDIDATES` (4) kept, rest counted in
`omitted()`.

## Invariants

- Deterministic, pure functions; no global state.
- Port hint never creates, removes or upgrades a match.
- Known transport excludes protocols not defined over it.
- `evidence.start <= evidence.end <= payload.len()`.
- No panics: reads via `get`/`first_chunk`; arithmetic on small bounded
  offsets, checked where input-derived (DNS walk); bounded scans.

## Resource limits (estimates)

See README: ~1 KiB stack for `identify`, no heap, ≤ ~2.1 KiB of input read per
matcher.

## Error model

Infallible: every input yields an `Identification`.

## Dependencies and features

None. `alloc`/`std` reserved. No dependency on other packages in this
repository (deeper parsing belongs in `dns-observation`, `dhcp-observation`,
`tls-policy`, ... and can be chained by callers).

## Threat model

Adversarial payloads aiming at panics or excessive work → bounded reads.
Adversarial payloads aiming at misidentification → callers get confidence and
evidence; Low/Medium must not drive security decisions. Payload bytes are not
copied or printed by this crate.

## Open questions

- Confidence calibration is a documented judgement, not a measured false-positive
  rate; a corpus-based evaluation is future work.
- Whether to add QUIC v2 (RFC 9369), SMB1 and DNS-over-TCP matchers.
- Whether RDP plain TPKT/X.224 should be split into a separate "ISO transport"
  protocol instead of RDP Low.
