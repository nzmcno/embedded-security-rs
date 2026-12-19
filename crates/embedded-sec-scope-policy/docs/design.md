# Design

## Problem

Defensive tooling must only act on explicitly authorized targets, within the agreed window, with the
agreed operation kinds and budgets. See `../../specifications/scope-policy.md`.

## Non-goals

I/O, scanning, packet generation, clocks, DNS resolution, wildcard languages, persistence.

## Evidence of gap (links, date checked)

2026-12-19: https://crates.io/crates/ipnet (2.12.3, `#![no_std]`), https://crates.io/crates/cidr
(0.3.2), https://crates.io/crates/reliakit-ratelimit (1.1.0, MSRV 1.85),
https://crates.io/crates/throttle-machines (0.6.1). All are building blocks; none provides the
scope/deny/budget policy layer. Negative search is not proof of absence.

## Public API

Value types: `Ipv4Cidr`, `Ipv6Cidr`, `MacAddr`, `MacPrefix`, `BleAddress`/`BleAddrKind`, `Ssid`,
`DnsName`, `Target`, `Operation`, `OperationSet`, `Matcher`, `TargetRule`, `ValidityWindow`,
`RateLimit`, `OperationBudget`. Policy: `AuthorizationScope::{new, evaluate, budget, ...}`.
Enforcement: `ScopeEnforcer::{new, check, check_with_bytes, consume, usage, remaining_operations,
denials, rate_buckets_in_use}`. Results: `Decision`, `DenyReason`. Errors: `ScopeError`.

Design choices:

- **Split immutable scope from mutable state.** `AuthorizationScope` borrows caller data (often
  `'static`), so rule capacity costs no RAM in this crate; `ScopeEnforcer` owns only counters.
- **Per-rule operation sets** let one scope allow passive observation broadly and active probing
  narrowly; deny rules use the same shape (usually `OperationSet::ALL`).
- **Plan / apply** in `consume`: a `Plan` is computed with `&self` (shared with `check`), then applied
  with no fallible steps, so a denial never partially charges.
- **Canonicalisation** of IPv4-mapped IPv6 targets closes a deny-list bypass.
- **Bucket reclamation**: a bucket refilled to capacity is indistinguishable from a new one, so it
  can be reused without loosening limits.
- **Token bucket in integer math**: whole periods only, capacity-capped, refill time reset when full,
  no refill if time does not advance.

## Input/output formats

Text forms accepted by parsers: `a.b.c.d/p`, IPv6 `addr/p`, `xx:xx:xx:xx:xx:xx`,
`xx:xx:xx:xx:xx:xx/bits`, DNS names (LDH + `_`, optional trailing dot). No output format.

## Invariants

Default deny; deny wins; `check` is pure; counters saturate; no partial charge on denial; duplicate
budgets impossible; window bounds ordered.

## Resource limits (estimates)

Scope ~80 B; enforcer ~B×32+192 B; O(rules + B) per decision.

## Error model

`ScopeError` for construction/parsing (Copy, `Display`, `core::error::Error`, `#[non_exhaustive]`).
Denials are values (`DenyReason`), not errors.

## Dependencies and features

None. Optional `serde` derives on plain enums.

## Threat model

Protects against operator mistakes, typos in scope files (strict parsing), stale engagements (window),
runaway automation (budgets, rate limits) and alternate-representation bypasses (IPv4-mapped IPv6,
DNS case and trailing dot, label boundary tricks such as `badexample.test`). Does not protect against
a malicious caller in the same address space, DNS rebinding (no resolution here), or MAC/BLE address
spoofing by the target.

## Open questions

- Should budgets be shareable across operations (a global ops budget)?
- Snapshot/restore API for budget state across reboots.
- Optional `ipnet` bridge (`From<ipnet::Ipv4Net>`) behind a feature.
