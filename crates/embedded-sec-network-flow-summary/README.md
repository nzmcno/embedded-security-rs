# embedded-sec-network-flow-summary

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free bidirectional flow accounting for packet metadata
supplied by the caller. Intended for authorized, passive, defensive monitoring
on small devices (ESP32-S3 class): which IP conversations happened, how much
traffic flowed in each direction, when, and with how many SYN/FIN/RST flags.
The crate never captures or sends traffic.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (1.83 with the `etherparse` feature) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API uses allocation |
| `std` | no | implies `alloc` |
| `etherparse` | no | `extract_from_ethernet` / `extract_from_ip` via etherparse 0.21 (`default-features = false`, no_std) |

## What it provides

- `FlowKey` (IPv4 or IPv6 pair, ports, IP protocol number) and `TcpFlags` (raw flags octet).
- `FlowTable<N>`: up to `N` flows; a packet in either orientation updates the same `FlowRecord`
  (forward = orientation of the first packet seen); per-direction packets/bytes;
  first/last seen; SYN/FIN/RST counters (TCP keys only).
- Idle expiry: `poll_expired(now_ms)` hands out flows silent for `idle_timeout_ms`.
- Full table: idle flows are reclaimed first; then `FullTablePolicy::EvictLeastRecentlySeen`
  or `AggregateNewFlows`. Retired or untracked traffic goes to `OverflowBucket` — nothing is
  silently dropped. Invariant: `totals == active + overflow + handed out`.
- `ProtocolCounters`: IPv4/IPv6, TCP/UDP/ICMP/ICMPv6/other.
- `top_by_bytes::<K>()`: top-K flows by total bytes, no allocation.

## Example

```rust,ignore
use core::net::Ipv4Addr;
use embedded_sec_network_flow_summary::{ip_protocol, FlowKey, FlowTable, FlowTableConfig, TcpFlags};

let mut table: FlowTable<32> = FlowTable::new(FlowTableConfig::default());
let key = FlowKey::ipv4(Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2), 50_000, 80, ip_protocol::TCP);
table.record(key, 60, Some(TcpFlags::SYN), 1_000);
table.record(key.reversed(), 60, Some(TcpFlags::SYN | TcpFlags::ACK), 1_002);
while let Some(done) = table.poll_expired(200_000) {
    // export `done` (redact addresses first if required)
}
```

With `etherparse`:

```rust,ignore
let p = embedded_sec_network_flow_summary::extract_from_ethernet(frame)?;
table.record(p.key, p.wire_length, p.tcp_flags, now_ms);
```

See `examples/summarize.rs`.

## Resource use (estimates, not measurements)

- `FlowRecord` ≈ 104 bytes; `Option<FlowRecord>` ≤ 112 bytes.
- `FlowTable<N>` ≈ `112 × N + 150` bytes (N = 64 → ≈ 7.3 KiB). Place large tables in a `static` (e.g. via `static_cell`) rather than on the stack.
- `TopFlows<K>` ≈ `4 × K + 4` bytes on 32-bit targets (`8 × K + 8` on 64-bit hosts; borrowed references).
- `record`, `get`, `poll_expired`, `remove`: O(N) linear scans. `top_by_bytes::<K>`: O(N·K). No recursion, no allocation.

## Limitations and unsupported cases

- Linear lookup: intended for N up to a few hundred.
- No TCP state machine, no stream reassembly, no payload inspection, no IP fragment reassembly (non-first fragments are keyed with ports 0, which places them in a separate flow).
- A port of 0 in a `FlowKey` usually means "not visible", not the real port 0. Do not feed it to a port-based allow/deny check as if it had been observed; pass "ports unknown" there instead (for example `Transport::Protocol` in `embedded-sec-flow-acl`).
- Length semantics are the caller's choice (frame vs. IP length); the bridge reports the slice length.
- Timestamps are caller-supplied; out-of-order timestamps are folded with min/max, a backwards clock never expires anything.
- The `etherparse` feature raises MSRV to 1.83. etherparse 0.21 also reports ARP as a network layer; the bridge returns `Error::NotIp` for it.
- Identifiers are returned as-is; redaction is out of scope.

## Reused crates vs. new code

- Reused: `etherparse` 0.21 (optional) for raw-byte slicing — no in-crate packet parser.
- New: the flow table, counters, overflow accounting, expiry and top-K selection
  (no no_std fixed-capacity equivalent was found; see `docs/design.md`).

## License

Licensed under either of MIT or Apache-2.0 at your option.
