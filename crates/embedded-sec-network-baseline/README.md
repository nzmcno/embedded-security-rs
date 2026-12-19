# embedded-sec-network-baseline

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Compare observed network metadata with an explicit allowlist baseline and get
typed, deduplicated deviations, with fixed memory and no allocation. For
operators of small, well-known networks (labs, OT cells, IoT segments) doing
authorized, passive, defensive monitoring. The crate never probes hosts.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API uses allocation |
| `std` | no | implies `alloc` |

## What it provides

- `Baseline<'a>`: borrowed slices of `ExpectedHost` (`HostId::{Mac, Ip, MacIp}`, `required` flag),
  `Service { ip, protocol, port }`, `Protocol::{EtherType, Ip}`; optional `NewHostRate`;
  `host_missing_timeout_ms` (0 = off); `suppression_window_ms` (0 = off).
- `BaselineMonitor<'a, H, D>`: `observe(Observation, now_ms, &mut out)`, `check_missing(now_ms, &mut out)`.
- `Deviation::{UnknownHost, UnknownService, UnexpectedProtocol, HostMissing, RateExceeded}` with evidence (identity, index, last seen, counts, timestamps).
- `Deviations<M>`: bounded output; overflow counted in `dropped()`.
- Dedup: each deviation key reported at most once per suppression window; full dedup table evicts the least recently reported key (fail-open, counted).

Host matching compares only the fields present on both sides: expected `MacIp(m, i)` accepts observed
`Mac(m)`, `Ip(i)` or `MacIp(m, i)`; observed `MacIp(m, other)` is an `UnknownHost`.

## Example

```rust,ignore
use core::net::{IpAddr, Ipv4Addr};
use embedded_sec_network_baseline::*;

const GW: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
static HOSTS: [ExpectedHost; 1] = [ExpectedHost::required(HostId::MacIp(MacAddr([2, 0, 0, 0, 0, 1]), GW))];
static SERVICES: [Service; 1] = [Service::new(GW, 17, 53)];
static PROTOCOLS: [Protocol; 1] = [Protocol::EtherType(0x0800)];

let baseline = Baseline::new(&HOSTS, &SERVICES, &PROTOCOLS).with_host_missing_timeout(60_000);
let mut monitor: BaselineMonitor<'_, 8, 32> = BaselineMonitor::new(baseline, now_ms)?;
let mut out: Deviations<8> = Deviations::new();
monitor.observe(Observation::Service(Service::new(GW, 6, 23)), now_ms, &mut out);
monitor.check_missing(now_ms, &mut out);
for d in out.iter() { /* export */ }
out.clear();
```

See `examples/allowlist.rs`.

## Resource use (estimates, not measurements)

- `BaselineMonitor<H, D>` ≈ `16 × H + 48 × D + ~120` bytes (+ borrowed baseline, usually in flash).
- `Deviations<M>`: unmeasured estimate, roughly `56 × M + 16` to `64 × M + 24` bytes. The per-slot size (`size_of::<Option<Deviation>>()`) depends on pointer width (`usize` fields), `u64` alignment and enum layout; the largest variant (`HostMissing`) may round up to 64 bytes on 64-bit hosts. Measure with `size_of` on the target before choosing `M`.
- `observe`: O(hosts + services + protocols + D). `check_missing`: O(hosts × D). No allocation, no recursion.

## Limitations and unsupported cases

- Exact matching only: no CIDR prefixes, port ranges or wildcards.
- No learning mode; the baseline is explicit configuration.
- The rate limit uses fixed windows and counts unknown hosts whose key is not in the dedup table; with a small `D`, a returning unknown host can be counted as new again.
- Expected `Mac(m)` cannot match an IP-only observation (nothing comparable); list `MacIp` when both are known.
- Empty baseline slices mean "nothing expected" for that kind.
- Timestamps are caller-supplied; a backwards clock suppresses rather than repeats reports.
- Identifiers are reported as-is; redact before export.

## Reused crates vs. new code

- Reused: `core::net` address types.
- New: the whole comparison/dedup layer (no no_std allowlist-baseline crate found; see `docs/design.md`).

## License

Licensed under either of MIT or Apache-2.0 at your option.
