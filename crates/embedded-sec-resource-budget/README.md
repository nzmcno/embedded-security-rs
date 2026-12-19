# embedded-sec-resource-budget

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded resource accounting and diagnostic counters for `no_std` defensive-assessment
firmware: budgets with typed exhaustion and nested sub-budgets that can never exceed
their parent, deadlines against a caller clock, a fuel meter for parser loops,
saturating counters/gauges with high-water marks, a fixed-capacity named counter
registry with text snapshots, and an overflow-safe token-bucket rate limiter. It keeps
attacker-driven work bounded and makes diagnostic numbers trustworthy (no wrap-around).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Dependencies | none |
| MSRV | 1.81 (edition 2021) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | no API change (template parity) |
| `std` | no | implies `alloc`; no API change |

No atomics feature yet: a `portable-atomic`-backed shared counter is future work.

## Example

```rust,ignore
use embedded_sec_resource_budget::{Budget, CounterRegistry, Resource, TokenBucket, WorkMeter};

let mut session = Budget::new(Resource::Operations, 100);
{
    let mut phase = session.sub_budget(10);   // charges `session` too
    phase.try_consume(1)?;                    // Err(Exhausted { .. }) when out
}
let mut meter = WorkMeter::new(256);          // per-frame parse steps
meter.step()?;

let mut reg = CounterRegistry::<8>::new();
let rx = reg.register("wifi.frames_rx")?;
reg.increment(rx)?;
reg.write_snapshot(&mut uart_writer)?;        // "wifi.frames_rx=1\n"

let mut limiter = TokenBucket::new(5, 200, now_ms)?; // burst 5, then 1 per 200 ms
limiter.try_acquire(now_ms, 1)?;              // Err(RateLimited { retry_after_ms })
```

See `examples/session_budget.rs`.

## Semantics

- Failed consumption never changes any state (budget, sub-budget chain, meter, bucket).
- `SubBudget` charges itself and all ancestors or nothing; dropping it refunds nothing.
- Clocks are caller-supplied `u64` milliseconds. Backwards clocks count as no elapsed time
  (`Deadline`) and add no tokens (`TokenBucket`).
- Counters and gauges saturate; they never wrap.
- Registry names: 1..=32 bytes of `[a-z0-9_.-]`, unique; snapshot format `name=value\n`.

## Resource use (estimates, not measurements)

| Type | Size (32-bit target) |
|---|---|
| `Budget` | ~32 bytes (3 × u64 + resource tag, padded) |
| `SubBudget` | 16 bytes + pointer |
| `Deadline` | 16 bytes |
| `WorkMeter` | 8 bytes |
| `Counter` / `Gauge` | 8 / 16 bytes |
| `CounterRegistry<N>` | `N × (8 + 8)` bytes + 4 (`&'static str` is 2 words) |
| `TokenBucket` | 24 bytes |

No heap, no recursion except sub-budget charging, whose depth equals the static nesting
of `SubBudget` types written in code.

## Limitations and unsupported cases

- Single-owner `&mut` API; not `Sync`-shared. Use a critical-section mutex for ISR sharing.
- `CounterId`s from another registry are detected only when out of range.
- `TokenBucket` resolution is one token per interval (integer); `retry_after_ms` is an
  estimate assuming a monotonic clock.
- No policy: deciding what to budget is the caller's (or `embedded-sec-scope-policy`'s) job.

## Reused crates vs. new code

All code is new. Evaluated (see `docs/design.md`): rate-limiter-only crates
(`reliakit-ratelimit`, `throttle-machines`, `burster`, `ratelock`), `qubit-budget`
(not `no_std`), `heapless`, `portable-atomic` (future feature).

## License

Licensed under either of MIT or Apache-2.0 at your option.
