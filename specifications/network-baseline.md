# Specification: embedded-sec-network-baseline

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-05 |

## Problem

An operator of a small, well-known network (lab, OT cell, IoT segment) wants a
device to compare observed network metadata against an explicit allowlist
baseline and report typed deviations: unknown hosts, unknown services,
unexpected protocols, expected hosts that went silent, and bursts of new hosts.
Each deviation must be reported once per key within a suppression window, with
bounded memory and no allocation.

## Non-goals

- No packet parsing (callers feed metadata, e.g. from `embedded-sec-network-flow-summary`,
  `embedded-sec-arp-observation` or their own stack).
- No active probing/scanning to confirm hosts; passive only.
- No learning mode / automatic baseline generation (explicit configuration only).
- No CIDR/prefix matching, port ranges or wildcards (exact matches only in 0.1).
- No persistence of state.

## Evidence of gap

Checked 2026-12-19. Negative search results are not proof of absence.

| Candidate | Version | URL | License | no_std | Missing |
|---|---|---|---|---|---|
| flowscope (`asset` feature) | 0.26.0 | https://docs.rs/flowscope/0.26.0/flowscope/ | MIT OR Apache-2.0 | not documented, heap-based deps (`lru`, `ahash`), MSRV 1.97 | Asset discovery, no explicit allowlist baseline / typed deviation policy with suppression. |
| arpwatch (C tool) | n/a | https://ee.lbl.gov/ (reference family only, BSD-style; not used) | n/a | n/a | Host-only daemon; not a library; code not consulted. |
| crates.io search `network baseline`, `network anomaly`, `arpwatch` | — | https://crates.io/api/v1/crates?q=network%20baseline | — | — | No relevant crate returned. |

Gap: no no_std allowlist-baseline comparison layer with typed, deduplicated deviations was found.

## Public API (sketch)

```rust,ignore
pub struct MacAddr(pub [u8; 6]);
pub enum HostId { Mac(MacAddr), Ip(IpAddr), MacIp(MacAddr, IpAddr) }
pub struct ExpectedHost { pub id: HostId, pub required: bool }
pub struct Service { pub ip: IpAddr, pub protocol: u8, pub port: u16 }
pub enum Protocol { EtherType(u16), Ip(u8) }
pub struct NewHostRate { pub max_new_hosts: u32, pub window_ms: u64 }
pub struct Baseline<'a> {
    pub hosts: &'a [ExpectedHost], pub services: &'a [Service], pub protocols: &'a [Protocol],
    pub new_host_rate: Option<NewHostRate>, pub host_missing_timeout_ms: u64, pub suppression_window_ms: u64,
}
pub enum Observation { Host(HostId), Service(Service), Protocol(Protocol) }
pub enum Deviation {
    UnknownHost { host, at_ms }, UnknownService { service, at_ms },
    UnexpectedProtocol { protocol, at_ms },
    HostMissing { baseline_index, host, last_seen_ms: Option<u64>, at_ms },
    RateExceeded { new_hosts, window_start_ms, limit, at_ms },
}
pub struct Deviations<const M: usize>;   // bounded output with `dropped()` counter
pub struct BaselineMonitor<'a, const H: usize, const D: usize>;
impl BaselineMonitor {
    pub fn new(baseline: Baseline<'a>, now_ms: u64) -> Result<Self, Error>;
    pub fn observe<const M: usize>(&mut self, obs: Observation, now_ms: u64, out: &mut Deviations<M>);
    pub fn check_missing<const M: usize>(&mut self, now_ms: u64, out: &mut Deviations<M>);
    pub fn stats(&self) -> MonitorStats;
}
```

`H` = maximum number of baseline hosts tracked for presence (construction fails
if `baseline.hosts.len() > H`). `D` = capacity of the deduplication table.

## Input/output formats

Typed metadata only; caller timestamps in milliseconds.

## Invariants

1. A deviation with key K is emitted at most once per `suppression_window_ms`
   while K stays in the dedup table. `suppression_window_ms == 0` disables suppression.
2. When the dedup table is full, the least recently reported entry is replaced
   (fail-open: a duplicate may be reported, a new deviation is never hidden);
   counted in `stats().dedup_evictions`.
3. When the output buffer is full, deviations are counted in `Deviations::dropped()`
   (never silently discarded).
4. Host matching compares only the identifier fields present on both sides;
   at least one must be comparable and all comparable fields must be equal.
5. All work per call is bounded by `hosts.len() + services.len() + protocols.len() + D`.
6. Non-monotonic timestamps never panic (saturating arithmetic).

## Resource limits

`DedupEntry` ≈ 48 bytes (key with `HostId` up to ~26 bytes + u64), `HostState` = 16 bytes.
Monitor RAM ≈ `16 × H + 48 × D + ~120` bytes plus the borrowed baseline slices
(estimate, not measured). `Deviations<M>` ≈ `56 × M` bytes.

## Error model

`Error::TooManyBaselineHosts { capacity, configured }`, `Error::InvalidRateWindow`
(`#[non_exhaustive]`, Copy, `Display`, `core::error::Error`).

## Dependencies / features

None. Features: `alloc` (reserved), `std` (implies `alloc`).

## Licensing rationale

Independently authored, MIT OR Apache-2.0. No code consulted from arpwatch,
Zeek or other tools; behaviour defined from this specification.

## Threat model

An attacker can flood unknown identifiers to (a) exhaust the dedup table → fail-open
duplicates (counted), (b) overflow the output buffer → counted drops,
(c) trigger RateExceeded (the intended signal). Identifiers in deviations are
personal data; callers should redact before export.

## Synthetic examples

RFC 5737 / RFC 3849 addresses, locally administered MACs `02:00:00:00:00:xx`.

## Acceptance cases

- Known host/service/protocol → no deviation; unknown → one typed deviation.
- Same unknown twice inside suppression window → one deviation; after window → two.
- Required host not seen for `host_missing_timeout_ms` → HostMissing once per window; seen again → no further report.
- New-host rate: `max+1` distinct unknown hosts within window → RateExceeded.
- Dedup table full → eviction counted, deviation still reported.
- Output buffer full → `dropped()` increments.
- `new` with more hosts than `H` → `TooManyBaselineHosts`.

## Validation status

NOT_RUN.
