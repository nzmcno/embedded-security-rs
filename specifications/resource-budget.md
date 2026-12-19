# Specification: embedded-sec-resource-budget

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-23 |
| Date checked | 2026-12-19 |

## Problem

Every analysis crate here bounds its work (max records, max elements, work budgets),
and firmware composing them needs to (a) give an assessment session a total operation /
byte / time allowance that nested phases cannot exceed, (b) meter parser steps, (c)
expose diagnostic counters (frames seen, dropped, findings emitted) with peak values,
and (d) rate-limit expensive actions (exports, log lines). These are small, but each
crate re-inventing them leads to inconsistent overflow behaviour. `scope-policy`
specifies operation budgets for *authorisation*; this crate is the generic accounting
primitive set it (and others) can use, without policy.

## Non-goals

- No clocks: time is always passed in (`now_ms: u64`).
- No atomics / interrupt sharing in this version (single-owner `&mut` API). Sharing
  across interrupt contexts is the caller's job (e.g. `critical_section::Mutex<RefCell<_>>`).
  A `portable-atomic` counter variant is **future work** (portable-atomic 1.15.0,
  Apache-2.0 OR MIT, was inspected but not adopted to keep zero dependencies).
- No async waiting, no scheduling, no policy decisions about *what* to limit.

## Evidence of gap (checked 2026-12-19)

| Crate | Version | License | no_std | Notes / missing |
|---|---|---|---|---|
| [reliakit-ratelimit](https://crates.io/crates/reliakit-ratelimit) | 1.1.0 | MIT | yes (docs) | Clock-agnostic token bucket only; MSRV 1.85. No budgets/counters. |
| [throttle-machines](https://crates.io/crates/throttle-machines) | 0.6.1 | MIT | yes (description) | GCRA/token bucket/fixed window on `Duration`; MSRV 1.99. Rate limiting only. |
| [burster](https://crates.io/crates/burster) | 0.1.2 | MIT | stack-allocated rate limiter | Rate limiting only. |
| [ratelock](https://crates.io/crates/ratelock) | 0.1.1 | Apache-2.0 | std + no_std, lock-free | Rate limiting only, atomics. |
| [qubit-budget](https://crates.io/crates/qubit-budget) | 0.11.0 | Apache-2.0 | not `#![no_std]` in `src/lib.rs` (inspected); optional bigdecimal/num-bigint | Resource-limit accounting for a different ecosystem; MSRV 1.100.1. |
| [heapless](https://crates.io/crates/heapless) | 0.9.4 | MIT OR Apache-2.0 | yes | Containers only (could hold a registry, but adds a dependency for a 20-line array). |
| [portable-atomic](https://crates.io/crates/portable-atomic) | 1.15.0 | Apache-2.0 OR MIT | yes | Atomics polyfill — relevant only for a future shared-counter feature. |

No inspected crate combines nested budgets with parent charging, a step meter,
saturating counters/gauges with high-water marks, a fixed-capacity named-counter
registry with text snapshot export, and an overflow-safe token bucket, dependency-free
at MSRV 1.81. Rate-limiter-only crates exist but each adds a dependency with a higher MSRV
for ~60 lines. Negative search ("token bucket no_std", "rate limiter no_std",
"resource budget", "fuel meter") is not proof of absence.

## Public API

```rust,ignore
#[non_exhaustive] pub enum Resource { Operations, Bytes, Milliseconds, Steps, Other(u8) }

pub trait Account {                         // seam for nesting (Budget, SubBudget)
    fn try_charge(&mut self, amount: u64) -> Result<(), Exhausted>;
    fn available(&self) -> u64;
    fn resource(&self) -> Resource;
}
pub struct Exhausted { pub resource: Resource, pub requested: u64, pub available: u64 }

pub struct Budget;                          // limit, used, peak_used
impl Budget {
    pub const fn new(resource: Resource, limit: u64) -> Self;
    pub fn try_consume(&mut self, amount: u64) -> Result<(), Exhausted>;
    pub fn release(&mut self, amount: u64);  // saturating; for reservations
    pub fn limit/used/remaining/peak_used/resource/is_exhausted
    pub fn reset(&mut self);
    pub fn sub_budget(&mut self, limit: u64) -> SubBudget<'_, Self>;
}
pub struct SubBudget<'p, P: Account + ?Sized>;
impl SubBudget { try_consume, remaining (min(own, parent)), used, limit, sub_budget }

pub struct Deadline;   // new(start_ms, allowance_ms); check(now_ms) -> Result<(), Exhausted>; remaining_ms(now_ms); elapsed_ms(now_ms)

pub struct WorkMeter;  // u32 fuel
impl WorkMeter { new(fuel); step() -> Result<(), Exhausted>; steps(n); remaining(); spent(); is_exhausted() }

pub struct Counter;    // u64 saturating: increment, add, get, is_saturated, reset
pub struct Gauge;      // u64 value + peak: set, increase, decrease (saturating), get, peak, reset_peak
pub struct CounterId;  // opaque index
pub struct CounterRegistry<const N: usize>;
impl<const N: usize> CounterRegistry<N> {
    pub const fn new() -> Self;
    pub fn register(&mut self, name: &'static str) -> Result<CounterId, Error>;
    pub fn find(&self, name: &str) -> Option<CounterId>;
    pub fn increment(&mut self, id: CounterId) -> Result<(), Error>;
    pub fn add(&mut self, id: CounterId, n: u64) -> Result<(), Error>;
    pub fn get(&self, id: CounterId) -> Option<u64>;
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, u64)>;
    pub fn reset_all(&mut self);
    pub fn write_snapshot<W: fmt::Write>(&self, out: &mut W) -> fmt::Result; // "name=value\n" lines
    pub fn len/is_empty/capacity
}

pub struct TokenBucket;
impl TokenBucket {
    pub fn new(capacity: u32, refill_interval_ms: u32, now_ms: u64) -> Result<Self, Error>; // starts full
    pub fn try_acquire(&mut self, now_ms: u64, tokens: u32) -> Result<(), Error>; // RateLimited{retry_after_ms}
    pub fn available(&mut self, now_ms: u64) -> u32;
    pub fn capacity(&self) -> u32;
}

#[non_exhaustive]
pub enum Error { Exhausted(Exhausted), RegistryFull, DuplicateName, InvalidName,
                 UnknownCounter, InvalidConfig, RateLimited { retry_after_ms: u64 },
                 RequestExceedsCapacity }
```

## Semantics and invariants

- `Budget::try_consume(a)`: succeeds iff `a ≤ remaining`; on failure nothing changes.
  `used` never exceeds `limit`; `peak_used` is the max of `used` ever observed.
- `SubBudget::try_consume(a)`: checks own remaining, then charges the parent (which may
  fail without side effects), then commits own. Both are charged or neither. Effective
  remaining = `min(own, parent.available())`. A sub-budget limit larger than the parent's
  remaining is allowed but can never be used beyond the parent.
- Dropping a `SubBudget` does not refund the parent (consumed work stays consumed).
- `Deadline`: elapsed = `now.saturating_sub(start)`; a clock that goes backwards counts
  as zero elapsed. `check` fails iff elapsed > allowance (elapsed == allowance is OK).
- `WorkMeter::step` fails once fuel is 0; `spent + remaining == initial fuel` always.
- `Counter`/`Gauge`: saturating at `u64::MAX`/0; never panic or wrap.
- Registry names: 1..=32 bytes of `[a-z0-9_.-]`, unique. Capacity N fixed; IDs from a
  different registry are detected only if out of range (documented).
- `TokenBucket`: integer tokens; one token per `refill_interval_ms`. On refill, whole
  intervals elapsed since `last` are converted to tokens (capped at capacity) and `last`
  advances by exactly those intervals (no drift); when full, `last = now`. Clock going
  backwards: no refill and `last` unchanged. `tokens > capacity` → `RequestExceedsCapacity`.
  `retry_after_ms` = `deficit × interval − progress` (saturating) — an estimate under a
  monotonic clock. All arithmetic in `u64` with checked/saturating ops.

## Resource limits (estimates)

`Budget` 32 B; `SubBudget` 24 B + pointer; `WorkMeter` 8 B; `Counter` 8 B; `Gauge` 16 B;
`CounterRegistry<N>` ≈ `N × (16 + 8)` B + 8 B on 32-bit targets (`&'static str` is 8 B
there); `TokenBucket` 24 B. No heap, no recursion except `SubBudget` charging which is
bounded by the static nesting depth of the types.

## Error model

`Exhausted` (struct) and `Error` (enum, wraps `Exhausted`, `From<Exhausted>`), both
`Copy + Eq + Display + core::error::Error`, `#[non_exhaustive]`.

## Dependencies / features

None. `alloc`/`std` features exist for template parity.

## Threat model

Budgets bound attacker-driven work (e.g. adversarial frames forcing many parse steps).
Overflow-safe arithmetic prevents counters from wrapping to small values (which could
hide floods). Counter names are `'static` and validated, so snapshot export cannot be
injected with control characters.

## Acceptance cases

1. Budget limit 10: consume 4 → ok, 6 → ok, 1 → `Exhausted{requested:1, available:0}`; consume 0 always ok.
2. Sub-budget limit 100 on parent with 5 remaining: consume 6 → `Exhausted{available:5}`; parent unchanged.
3. Sub-budget consume 3 charges parent 3; nested sub-sub-budget charges both ancestors.
4. `u64::MAX` limits and amounts: no overflow.
5. Deadline: boundary elapsed == allowance ok, +1 fails; backwards clock.
6. WorkMeter fuel 0, 1, `u32::MAX`; `steps(n)` larger than remaining leaves meter unchanged.
7. Counter saturation at `u64::MAX`; Gauge peak tracking and decrease below zero saturates.
8. Registry: duplicate, invalid names (empty, 33 bytes, uppercase, space, newline), full at N, snapshot text format exact.
9. TokenBucket: starts full; drain; refill after k intervals; cap; huge time jump (`u64::MAX`); backwards clock; retry estimate; request > capacity; invalid config 0.
10. Properties: Budget used ≤ limit for any sequence; TokenBucket tokens ≤ capacity for any (monotonic or not) time sequence.

## Validation status

NOT_RUN.
