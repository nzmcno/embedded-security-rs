# Design

## Problem

Report differences between observed network metadata and an explicit allowlist
(hosts, services, protocols, presence, new-host rate) on a no_std device, with
bounded memory and deduplicated output.

## Non-goals

Packet parsing, active probing, baseline learning, CIDR/range matching, persistence.

## Evidence of gap (links, date checked)

Checked 2026-12-19; see `../../specifications/network-baseline.md`. flowscope 0.26.0
(https://docs.rs/flowscope/0.26.0/flowscope/) offers host-side asset discovery
but no allowlist deviation policy and no fixed-capacity no_std design; crates.io
searches for `network baseline`, `network anomaly`, `arpwatch` returned nothing
relevant. Negative search results are not proof of absence.

## Public API

`Baseline`, `ExpectedHost`, `NewHostRate`, `HostId`, `MacAddr`, `Service`,
`Protocol`, `Observation`, `BaselineMonitor<'a, H, D>`, `MonitorStats`,
`Deviation`, `DeviationKind`, `Deviations<M>`, `Error`.

Design choices:

- `HostId` makes an empty identity unrepresentable.
- Baseline is borrowed so it can live in flash (`static`).
- Output is a caller-owned bounded buffer generic over `M` per call; overflow is counted.
- Dedup key excludes timestamps and evidence (`DeviationKey`, crate-private).
- Fail-open dedup eviction: better a duplicate than a hidden deviation.
- `observe` is infallible; configuration errors are caught in `new`.

## Input/output formats

Typed values only. Timestamps: caller milliseconds, any epoch.

## Invariants

See specification: once per key per window; bounded work; counted drops and
evictions; saturating arithmetic; `last_seen` never moves backwards.

## Resource limits (estimates)

`16 × H + 48 × D + ~120` bytes for the monitor; roughly `56 × M + 16` to `64 × M + 24` for the buffer (unmeasured; depends on pointer width, `u64` alignment and enum layout).

## Error model

`Error::TooManyBaselineHosts { capacity, configured }`, `Error::InvalidRateWindow`.

## Dependencies and features

None. No dependency on other packages in this repository; callers may feed it
with metadata from `embedded-sec-network-flow-summary` or `embedded-sec-arp-observation`.

## Threat model

Adversary-controlled identifiers can exhaust dedup/output capacity (counted) or
trigger rate deviations (intended). Spoofing an allowlisted identifier is not
detectable here. Identifiers are personal data.

## Open questions

- Prefix/range matching for services and hosts (P1?).
- Sliding instead of fixed rate window.
- Whether `HostMissing` should also cover services.
