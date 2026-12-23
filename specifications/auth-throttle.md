# Specification: embedded-sec-auth-throttle

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (specification written before the code) |
| Validation | NOT_RUN |
| Owner | agent-44 |

## Problem

A device with its own login, PIN entry or pairing surface must limit online guessing. Embedded lockouts usually
fail in three ways:

1. The failure is recorded *after* the comparison. Cutting the power in between gives unlimited tries.
2. The delay is kept in RAM. A reboot ends it.
3. Damaged or erased state is read as "no failures".

This crate is the state machine that avoids them. It counts the attempt before the credential is checked, says
how long to wait, and defines the bytes to persist.

## Non-goals

- No credentials: nothing is compared, hashed, stored or generated. The caller only reports "about to check" and
  "it succeeded".
- No storage driver, clock, timer or sleep.
- No per-address table. The number of buckets is fixed and small.
- No protection against someone who can write the storage or run code on the device.
- No protection against offline attacks on an extracted credential store.

## Evidence of gap

Checked 2026-12-23 through the crates.io API with the terms `rate limiter no_std`, `governor`, `login throttle`,
`brute force protection`, `account lockout`, `failed attempts`, `pin retry counter`, `exponential backoff
no_std`, `leaky-bucket`, `tower-governor`, `failsafe`, `embedded rate limit`, `lockout`, `ratelimit`, `attempt
limiter`, `monotonic counter flash`, and through the GitHub repository search (four queries, no hits). A negative
search is not proof of absence. Versions, licences and MSRVs come from the crates.io API; "source" marks what was
read in the published crate or on docs.rs.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| trussed-auth-backend | 0.2.0 | https://crates.io/crates/trussed-auth-backend | PIN storage with a persisted retry counter, `#![no_std]` (source) | Counter is part of a Trussed backend with PIN hashing, key wrapping and littlefs; no delays, no separate count-then-check step, not usable alone | Apache-2.0 OR MIT |
| throttle-machines | 0.6.1 | https://crates.io/crates/throttle-machines | GCRA, token bucket, fixed window; `#![no_std]`, caller-supplied time, state can be restored (source) | Constant rate: no failure or success, no growing delay, no lockout, no byte format, no reboot rule; MSRV 1.99 | MIT |
| reliakit-ratelimit | 1.1.0 | https://crates.io/crates/reliakit-ratelimit | Token bucket, `#![no_std]`, caller-supplied time (source) | As above, and no way to restore state seen; MSRV 1.85 | MIT |
| governor | 0.10.4 | https://crates.io/crates/governor | GCRA limiter, `no_std` with `alloc` (source) | Constant rate, in-memory state | MIT |
| tower_governor | 0.8.0 | https://crates.io/crates/tower_governor | HTTP middleware over `governor` | Server only | MIT OR Apache-2.0 |
| leaky-bucket | 1.1.5 | https://crates.io/crates/leaky-bucket | Async limiter | Depends on `tokio` and `parking_lot`; waits instead of refusing; MSRV 1.95 | MIT OR Apache-2.0 |
| failsafe | 1.3.0 | https://crates.io/crates/failsafe | Circuit breaker for outgoing calls | Depends on `parking_lot` and `rand`; in memory; not an authentication limiter | MIT |
| latchkey | 0.4.0 | https://crates.io/crates/latchkey | Sign-in policy for servers, with a wrong-password window whose state can be persisted by the caller (source) | `std` `HashMap`; needs trusted wall-clock time; Argon2, WebAuthn and other dependencies; MSRV 1.88 | MIT OR Apache-2.0 |
| durian-throttle | 0.1.0 | https://crates.io/crates/durian-throttle | Sliding-window failures with exponential delay | In RAM only (its description and source); reads the clock itself; depends on `lru` | MIT OR Apache-2.0 |
| mailrs-auth-guard, rune-axum-brute, uvb-brute-force | 2.1.0, 0.3.1, 0.2.1 | crates.io | Server lockouts | `dashmap`, `axum` and `tokio` based | Apache-2.0 OR MIT; MIT; MIT |

Nothing found combines `no_std`, growing delays, a power-cut-safe order and a persisted format. Storage itself is
solved elsewhere (for example `sequential-storage` 8.0.2, or the platform's NVS) and stays with the caller.

Decision **CREATE**, without runtime dependencies. The CRC-32 is ten lines; the `crc` crate 3.4.0 needs Rust 1.83,
above the repository's 1.81 floor.

### Requirements consulted

- NIST SP 800-63B-4, July 2025, read at https://pages.nist.gov/800-63-4/sp800-63b.html, publication record at
  https://csrc.nist.gov/pubs/sp/800/63/b/4/final.
  - Section 3.2.2 "Rate Limiting (Throttling)": consecutive failed attempts with one authenticator on one account
    are limited to **no more than 100**, by disabling the authenticator. It suggests waits that grow, for example
    from 30 seconds up to an hour. After a success, earlier failures should be disregarded. A disabled authenticator
    has to be bound to the account again; `administrative_reset` with an unchanged credential is less than that.
  - Section 3.2.10 "Activation Secrets": for a secret checked locally, such as a PIN, **no more than 10**
    consecutive failures.
  - Section 3.1.3, for out-of-band authentication: generating a new secret does not reset the failure count. The
    crate applies the same idea to `administrative_reset`.
- ETSI EN 303 645 V3.1.3 (2024-09), provision 5.1-5, read in the PDF at
  https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf, page 14. The device
  shall have a mechanism that makes successful brute-force attacks on authentication via **network interfaces**
  impracticable, unless a resource constraint of the use case prevents it. Its examples are a limit per time
  interval with growing intervals, and lockout or delay after a number of failures. The text also asks to guard
  against denial of service.

Using this crate does not by itself establish conformity with either document.

## Public API (sketch)

```rust,ignore
pub struct Policy;     // new(free_attempts, Delays, lockout_after) -> Result; ONLINE_GUESSING, LOCAL_PIN;
                       // delay_after_ms(failures), longest_delay_ms(), guesses_within(horizon_ms)
pub enum Delays { Doubling { first_ms, longest_ms }, Table(&'static [u64]) }
pub struct Limits;     // new(bucket, global), with_total_limit(n) -> Result, guesses_within(buckets, horizon_ms)

pub struct Now;        // uptime(ms), with_trusted_wall_clock(unix_ms)

pub struct Throttle<const B: usize>;
impl<const B: usize> Throttle<B> {
    pub fn restore(limits, StoredState<B>, Now) -> Self;
    pub fn recover(limits, Recovery, Now) -> Self;
    pub fn with_sequence_floor(self, u64) -> Self;
    pub fn check(&mut self, bucket, Now) -> Result<(), Refusal>;               // no write needed
    pub fn begin(&mut self, bucket, Now) -> Result<PendingWrite<'_, Permit>, Refusal>;
    pub fn record_success(&mut self, Permit) -> Result<PendingWrite<'_, ()>, StalePermit>;
    pub fn administrative_reset(&mut self) -> PendingWrite<'_, ()>;
    pub fn record(&self) -> Record;
}
pub struct PendingWrite<'t, T>;  // record(), persist_with(write) -> Result<T, E>, confirm_persisted() -> T
pub struct Permit;               // neither Clone nor Copy; fail()
pub enum Recovery { FirstBoot, LongestDelay, Locked }

pub struct StoredState<const B: usize>;  // decode, decode_newest(slot, slot), sequence, require_sequence(min)
pub struct Record;                       // as_bytes(), sequence()
```

## The order of an attempt

1. `begin` checks both limits. A refusal carries the remaining wait, or the reason of the lock, and changes
   nothing that needs to be written.
2. Otherwise the attempt is counted **as a failure**, and `begin` returns a `PendingWrite`.
3. The `Permit` inside is released only when the write closure returns `Ok`, or when the caller states
   `confirm_persisted()` (for asynchronous storage).
4. The caller checks the credential.
5. After a success, `record_success(permit)` removes the failures and yields the next record. After a failure
   nothing remains to be done.

| What goes wrong | Result |
|---|---|
| Power cut before or during the write | the attempt is not stored, but no credential was checked either |
| Power cut after the write | counts as a failure |
| Write reports an error | no permit; still counted in RAM |
| `PendingWrite` dropped | no permit; still counted in RAM |
| `Permit` dropped or leaked | counts as a failure |
| Success not written | after a reboot the attempt counts as a failure |
| Permit presented twice | does not compile |
| Permit from before an administrative reset | `StalePermit`, nothing changes |

`PendingWrite` borrows the throttle, so records reach the storage in order if each is written before the borrow
ends. `Permit` does not, so a slow check (pairing) on one bucket does not block the others.

A success clears the failures of its own bucket *up to its own attempt*. Attempts of the same bucket that began
later stay counted.

## Limits

- `free_attempts` k (1 to 100): the first k attempts need no wait. After f >= k consecutive failures the next one
  must wait D(f), measured from the start of the last attempt.
- `Doubling`: D(k+i) = min(first * 2^i, longest). `Table`: D(k+i) = table[i], the last entry repeats.
- `lockout_after` n: after n consecutive failures no attempt is allowed until `administrative_reset`.
- Rejected: k = 0 or k > 100, a first delay under one second (or an empty table), delays that decrease, a lockout
  that would come before the first delay.
- The *global* policy has the same form and is applied to the sum of all buckets' consecutive failures. Its wait
  runs from the last attempt of every bucket that still has failures. A success therefore removes only its own
  bucket's share; an owner logging in does not give an attacker on another bucket a fresh budget.
- The optional *total limit* counts every failure since the last administrative reset. Successes do not clear it.

Defaults:

| Preset | Free | Delays | Lockout |
|---|---|---|---|
| `Policy::ONLINE_GUESSING` | 5 | 30 s doubling to 1 h | 100 (63B-4 section 3.2.2) |
| `Policy::LOCAL_PIN` | 3 | 30 s doubling to 1 h | 10 (63B-4 section 3.2.10) |
| global policy of `Limits::default()` | 10 | 30 s, then 1 min | 100 |

The default global delay is short on purpose: it bounds rotation between buckets, while the owner on another
interface waits a minute at most. The lockout at 100 bounds the sum for a credential that several buckets share. It
does not suit a bucket for unknown user names: nobody succeeds there, so its failures add up until everybody is locked
out. Such a device needs a global policy without lockout. For a PIN that several buckets check, `LOCAL_PIN` has to be
the global policy as well; per bucket alone, eight buckets allow 80 guesses.

## Time

- Uptime in milliseconds is the authority within one boot.
- After `restore`, every bucket that has failures waits its full delay again, starting at the restore. Rebooting
  can only lengthen a wait.
- If the wall-clock time was known both at the attempt and now, the difference may shorten such a carried-over
  wait. It is ignored within the same boot. A caller that passes it asserts that it cannot be forged.
- Uptime earlier than the start of the wait (a clock set back, a wrapped 32-bit counter): the full delay starts
  again from the new value. Wall time going backwards gives no credit. All differences saturate.
- A forward jump of uptime cannot be told from real time. Uptime must come from a monotonic counter and be read anew
  for every call, under the throttle's lock. An outdated reading followed by a correct one ends a wait early.

## Persisted format, version 1

128 bytes, little-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `EATH` |
| 4 | 1 | version = 1 |
| 5 | 1 | bucket count B (1 to 8) |
| 6 | 1 | bit i: history of bucket i is unknown |
| 7 | 1 | bit 0: locked by `Recovery::Locked`; other bits zero |
| 8 | 8 | sequence, +1 for every change |
| 16 | 4 | total failures |
| 20 | 8 x 12 | per bucket: consecutive failures (4), wall-clock time of the last attempt in ms (8), 0 = unknown |
| 116 | 8 | zero |
| 124 | 4 | CRC-32 (ISO-HDLC) of bytes 0 to 123 |

Unused buckets are zero. Every later version must keep the length, the magic, the version position and the CRC
position, so that an unknown version can be told from damage. The delay is not stored; it follows from the count
and the current policy.

A CRC detects accidents. **Anyone who can write the storage can compute it.** Rollback of the storage to an older
valid record is only detected if the caller keeps a monotonic counter elsewhere: advance it to
`record.sequence()` after each write and pass it to `require_sequence`.

`decode_newest` takes two slots written alternately. A damaged slot next to a valid one is a torn write, which
never belongs to a checked attempt, so the valid one is used. A slot that is intact but unusable (other version,
other bucket count, invalid field) is an error, because it may be the newer one. The caller changes to the other slot
only after a write that succeeded.

### Recovery

Decoding never yields "no failures" for bad input. The caller chooses:

| Situation | Choice |
|---|---|
| First boot, known from an independent source such as a provisioning step | `FirstBoot` |
| `Erased`, but the device had been in use | `LongestDelay` or `Locked` |
| Damaged, unknown version, other bucket count, rolled back | `LongestDelay` or `Locked` |

`Erased` alone does not prove a first boot: a power cut between erase and write leaves the same bytes.
`LongestDelay` marks every bucket: it must wait the longest delay before every attempt, until a success in that
bucket or an administrative reset. It counts from zero. If an attacker can make the state unreadable repeatedly (a
single slot and power cuts), no lockout is reached and one guess per longest delay and bucket remains.

The recovered record goes to both slots, first to one that `decode` still accepts, if there is one. Otherwise a power
cut during the recovery leaves the older state as the valid one.

## Number of guesses

`Policy::guesses_within(t)` is the number of permits an attacker gets in time t, starting without failures and
without any success in between: the largest n <= lockout with D(1) + ... + D(n-1) <= t.
`Limits::guesses_within(buckets, t)` is the smallest of: buckets times the bucket value, the global value, the
total limit. It is an upper bound.

By hand for `ONLINE_GUESSING`: five attempts at 0 s, then 30, 90, 210, 450, 930, 1890, 3810 s (attempt 12), then one
per hour. One hour gives 11. One day gives 12 + floor((86400 - 3810) / 3600) = 12 + 22 = 34. Attempt 100 comes at
3810 + 88 * 3600 = 320610 s, about 3.7 days.

## Invariants

- For any sequence of attempts, reboots, power cuts and clock steps without a success, the permits issued up to
  real time t do not exceed `Limits::guesses_within(B, t)`, provided that neither uptime nor the passed wall clock
  advances by more than the real time that passed between two readings, and that the stored state is not lost.
- A refusal never needs a write.
- A permit is only released after the caller reported a completed write.

## Resource limits

Estimates, not measurements. State: 24 bytes per bucket for the counters, 16 for the timing, about 115 for
limits and the rest; `Throttle<4>` is about 275 bytes. One 128-byte record on the stack per change. At most 8 buckets;
`check` is O(B); the CRC takes about 1000 shift steps; `guesses_within` at most 64 steps or the table length.

Writes: one per attempt, one more per success, none per refusal. See the README for wear.

## Error model

`PolicyError`, `DecodeError`, `Refusal` and `StalePermit`, all `Copy` with `Display` and `core::error::Error`; the
enums are `#[non_exhaustive]`. An invalid bucket index is a refusal. The number of buckets is checked at compile
time.

## Dependencies / features

None. `alloc` and `std` are reserved. Dev: `proptest = "1"`. Fuzz only: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently authored, `MIT OR Apache-2.0`. The sources of the crates above were read to compare features; no
code was taken. Standards are cited and paraphrased.

## Threat model

- Attacker on an interface, with control over the power supply: covered, see the table above.
- Attacker who wants to lock the owner out: possible with any lockout. Buckets, the short global delay and the
  absence of a mandatory lockout reduce it. Documented for the integrator.
- Attacker with a valid low-privilege credential: clears the bucket they log in to. If other accounts share that
  bucket, this gives unlimited guesses at those, so the documentation requires one bucket per account or a total
  limit. They can also cause two writes per login without being throttled, which wears flash.
- Attacker who writes the storage, forges the wall clock passed as trusted, or runs code on the device: out of
  scope.

## Synthetic examples

Counters and times only. No credentials, addresses or device identifiers.

## Acceptance cases

- State machine: free attempts, each delay at its last millisecond, lockout, success, reset.
- Power cut at every step, and torn writes at every length with two slots.
- Reboot during a lockout, repeated reboots, wall clock present, absent, backwards and forged.
- Every byte of a record corrupted with every value; erased, zeroed, truncated and foreign input.
- Policy validation at each limit; saturation of counters.
- Buckets: independence, rotation bounded by the global policy, success clears only its share.
- Properties: agreement with a reference model that recomputes everything from a log; the permit bound; overlapping
  permits; round trip and arbitrary bytes.

## Validation status

NOT_RUN. Nothing has been compiled or executed.
