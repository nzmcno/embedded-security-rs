# Design

See `../../../specifications/resource-budget.md` (authoritative).

## Problem
Generic, dependency-free accounting primitives to bound attacker-driven work and to keep
trustworthy diagnostic counters in `no_std` firmware.

## Non-goals
Clocks, atomics/ISR sharing, async waiting, policy decisions.

## Evidence of gap (links, date checked 2026-12-19)
- reliakit-ratelimit 1.1.0 (MIT, MSRV 1.85) https://crates.io/crates/reliakit-ratelimit — token bucket only.
- throttle-machines 0.6.1 (MIT, MSRV 1.99) https://crates.io/crates/throttle-machines — rate limiting only.
- burster 0.1.2 (MIT) https://crates.io/crates/burster — rate limiting only.
- ratelock 0.1.1 (Apache-2.0) https://crates.io/crates/ratelock — lock-free token bucket only.
- qubit-budget 0.11.0 (Apache-2.0, MSRV 1.100.1) https://crates.io/crates/qubit-budget — not `#![no_std]`.
- portable-atomic 1.15.0 (Apache-2.0 OR MIT, MSRV 1.34) https://crates.io/crates/portable-atomic — candidate for a future shared-counter feature.

## Public API
`Account` (trait seam for nesting), `Budget`, `SubBudget`, `Deadline`, `WorkMeter`,
`Counter`, `Gauge`, `CounterRegistry`, `CounterId`, `registry::{is_valid_name, MAX_NAME_LEN}`,
`TokenBucket`, `Resource`, `Exhausted`, `Error`.

`Account` is the only trait: it exists because `SubBudget` must charge either a `Budget`
or another `SubBudget` (two real implementations).

## Invariants
- `Budget`: `used <= limit`, `peak_used >= used`.
- `SubBudget::try_consume`: check own → charge parent (atomic by induction) → commit own.
- `WorkMeter`: `spent + remaining == initial`.
- `TokenBucket`: `tokens <= capacity`; refill point only moves forward.
- No arithmetic can overflow: all additions are checked against remaining capacity or saturating.

## Resource limits (estimates)
See README table.

## Error model
`Exhausted` struct (resource, requested, available) and `Error` enum wrapping it
(`From<Exhausted>`, `source()` chain). Both `Copy + Eq + Hash + Display + core::error::Error`.

## Dependencies and features
None at runtime. Dev: `proptest` 1 (host only).

## Threat model
Adversarial inputs try to force unbounded work or to wrap counters to hide floods; both are
prevented. Registry names are validated `'static` strings, so snapshots cannot be used to
inject control characters.

## Open questions
- `portable-atomic` feature for ISR-shared counters (needs API verification and a
  critical-section strategy for Xtensa).
- Should `Budget` integrate with `embedded-sec-scope-policy` operation budgets directly?
  Kept independent until both APIs are validated.
