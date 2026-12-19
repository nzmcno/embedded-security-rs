# reviewer-03 — independent static review (2026-12-19)

Scope: `crates/embedded-sec-network-flow-summary`, `crates/embedded-sec-network-baseline`,
`crates/embedded-sec-arp-observation`. Static reading only: no cargo, rustc, tests or scripts run.
Confidence levels below are estimates. Nothing here is a compilation result.

## embedded-sec-network-flow-summary

| Location | Issue | Status |
|---|---|---|
| `src/bridge.rs` (whole file) | The etherparse 0.21.1 API was checked on docs.rs: `SlicedPacket::{from_ethernet, from_ip}`, `net`/`transport` fields, `NetSlice::{Ipv4, Ipv6, Arp}` (not non_exhaustive, so the `_` arm catches `Arp`), `TransportSlice::{Icmpv4, Icmpv6, Igmp, Udp, Tcp}`, `Ipv4Slice`/`Ipv6Slice::{header, payload}`, `IpPayloadSlice.ip_number`, `IpNumber(pub u8)`, `Ipv4HeaderSlice::source/destination -> [u8;4]`, `Ipv6HeaderSlice::source/destination -> [u8;16]`, TCP/UDP port methods, and the `TcpSlice` flag methods (`fin`…`cwr` -> bool). etherparse MSRV 1.83.0, `default = ["std"]` | All uses match. No change |
| `README.md:68` | The `TopFlows<K>` size was given as `8 × K + 8` "on 32-bit targets". References are 4 bytes there | Fixed: `4 × K + 4` (32-bit), `8 × K + 8` (64-bit) |
| `tests/etherparse_bridge.rs:147` | Assumes that strict `from_ethernet` errors for every prefix shorter than 34 bytes | Open (already listed as an assumption) |
| `tests/etherparse_bridge.rs:105,144` | `.get(..)` is called on a `const` array and the borrow is kept. This relies on constant promotion of the autoref | Open, low risk |

Checked with no finding: `record` borrow flow, `TopFlows` lifetimes and RPIT, the Copy requirements of `[None; N]`, MSRV APIs, saturating arithmetic, and the hand derivations (handshake counts, reclaim/evict/expiry boundaries, top-K insertion trace, and the IPv4 checksum 0xF6CB recomputed).

## embedded-sec-network-baseline

| Location | Issue | Status |
|---|---|---|
| `src/baseline.rs:90-107` | Author's question: are `const fn` builders on `mut self` with field assignment valid at 1.81? Yes. Mutable locals and assignment in `const fn` have been stable since 1.33 (`const_let`). `const_mut_refs` (1.83) only covers `&mut`, and no `&mut` is created here. The overwritten fields have no drop glue (no E0493) | Kept `const`. No change |
| `README.md:63` | `Deviations<M>` ≈ `56 × M` may be 64 × M on 64-bit hosts | Open (estimate) |

Checked with no finding: the disjoint-field borrows in `report`, the baseline slice copies before `&mut self` calls, construction of non_exhaustive enums from integration tests, proptest `Map: Clone` (proptest 1.12 source), and the hand derivations (suppression 999/1000, HostMissing 5000/11000, rate limit, dedup eviction).

## embedded-sec-arp-observation

| Location | Issue | Status |
|---|---|---|
| `README.md:63` | `Findings<M>` was estimated at `40 × M`. The largest variant has 40 bytes of fields plus a tag, so it is 48 | Fixed: `48 × M + 16` |
| `tests/arp.rs:158,161,164` | Same `const`-array `.get(..)` promotion pattern as above | Open, low risk |

Checked with no finding: `first_chunk`/`split_first_chunk` (1.77), `NonZeroU16::new` in a const, NLL in `learn`, functional update of `ArpMonitorConfig` from other crates, fixture offsets and lengths, every truncation prefix, window and TTL boundaries, eviction order, and the fuzz target.

## Estimated compile confidence (estimate only)

- flow-summary: high for the core crate. Medium-high with `--features etherparse`, because of etherparse runtime-behaviour assumptions in the tests, not because of API signatures.
- baseline: high.
- arp-observation: high.
