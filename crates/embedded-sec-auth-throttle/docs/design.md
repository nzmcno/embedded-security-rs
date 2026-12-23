# Design

The full specification, with the crate comparison and the record layout, is
`../../specifications/auth-throttle.md` in the source repository.

## Problem

Limit online guessing on a device that an attacker can also power-cycle.

## Non-goals

Credentials in any form, storage drivers, clocks, tables per address, protection against storage writers.

## Evidence of gap (links, date checked)

2026-12-23, crates.io: `trussed-auth-backend` 0.2.0, `throttle-machines` 0.6.1, `reliakit-ratelimit` 1.1.0,
`governor` 0.10.4, `leaky-bucket` 1.1.5, `failsafe` 1.3.0, `latchkey` 0.4.0 and others. None combines `no_std`,
growing delays, a power-cut-safe order and a persisted format. A negative search is not proof of absence.

## Public API

`Throttle<B>` (`restore`, `recover`, `check`, `begin`, `record_success`, `administrative_reset`), `PendingWrite`,
`Permit`, `Policy`/`Delays`/`Limits`, `Now`, `StoredState<B>`/`Record`/`Slot`, `Recovery`, and the error types.

## Design choices

- **The permit comes out of the write.** `begin` returns a `PendingWrite`; its closure has to return `Ok` before
  there is a `Permit`. The safe order is the shortest code. The way around it, `confirm_persisted`, is needed for
  asynchronous drivers and has a name that can be searched for.
- **`PendingWrite` borrows the throttle, `Permit` does not.** The borrow keeps two records from being written in
  the wrong order. A permit that borrowed as well would block every other interface during a pairing dialogue
  and could not be stored between two callbacks.
- **A success clears up to its own attempt.** The permit holds the bucket's attempt number; `failures` becomes the
  smaller of itself and the number of attempts begun since. Overlapping permits then behave as if every attempt
  had finished at once, and a success cannot hide a failure that began after it.
- **The global count is the sum of the buckets**, not a stored value. It cannot disagree with them, a success
  removes exactly its share, and the global wait goes back to the attacker's last attempt instead of being
  restarted by the owner's login.
- **Delays are measured from the start of an attempt.** Nothing has to be written after a failure.
- **Waits are not stored.** They follow from the count and the policy. After a reboot the full delay runs from the
  restore. Storing the remaining time would need periodic writes.
- **The wall clock only helps after a reboot.** Within a boot, uptime is better and cannot be set remotely.
- **Damage is not the same as an unusable record.** The CRC is checked before the version, so an unknown version is
  an intact record of a newer firmware. `decode_newest` refuses to fall back to an older slot then.
- **`LongestDelay` is a mark, not a made-up count.** Invented counts could reach a lockout together or be cleared in
  the wrong bucket.
- **Minimum delay of one second.** Shorter first delays hardly slow an attacker down but still cost one write per
  attempt.
- **Global policy is a required argument.** Leaving it out would be the easy mistake with several buckets.
- **Hand-written CRC-32.** `crc` 3.4.0 needs Rust 1.83. The check value of CRC-32/ISO-HDLC is tested.

## Input/output formats

The 128-byte record, see the module documentation of `src/record.rs`. The length is a multiple of common flash
write sizes (1 to 32 bytes).

## Invariants

- Permits up to real time t, without a success, never exceed `Limits::guesses_within(B, t)`, as long as neither
  uptime nor the passed wall clock advances by more than the real time that passed between two readings, and the
  stored state is not lost. Readings that are merely not ahead of real time are not enough: an outdated reading
  followed by a correct one counts as time that has passed.
- Refusals leave the record unchanged.
- The sequence number grows with every change, until it saturates.

Sketch for the first one. In a bucket, permit n+1 needs D(n) since the start of attempt n, because the count was
stored before permit n was released and a restart only moves the start of the wait forward. Attempts that were
counted but not stored add delay, never permits. The same holds for the sum of all buckets with the global delays,
since the global wait covers the last attempt of every bucket with failures.

## Resource limits (estimates)

See the README. At most 8 buckets.

## Error model

`PolicyError`, `DecodeError`, `Refusal`, `StalePermit`. An invalid bucket is refused. The number of buckets is a
compile-time assertion.

## Dependencies and features

None. `alloc` and `std` are reserved.

## Threat model

- Attacker with an interface and the power switch: covered.
- Attacker who denies service: reduced by buckets and short global delays, not removed.
- Attacker with a valid low-privilege credential: clears the bucket they log in to, and can wear out flash. If other
  accounts share that bucket, they get unlimited guesses at those. The integrator has to give each account a bucket of
  its own or set a total limit.
- Stored bytes are treated as hostile for memory safety and panics, but not for their meaning: a forged record with
  a valid CRC is accepted.
- `Debug` shows counters and times. There are no secrets to redact.

## Open questions

- Uptime that goes backwards is treated as a wrapped counter. Treating it as an outdated reading instead (always use
  the highest value seen) would make outdated readings harmless, but a wrapped 32-bit counter would then block for up
  to 49.7 days. The two cannot be told apart without knowing the width of the counter.
- The order of the two writes after a recovery is left to the caller. A function that returns it would be safer.
- A permit has no expiry. A caller with long dialogues should set a timeout of its own.
- Permits carry no identity of their throttle. Mixing two instances with the same number of resets is not detected.
- A migration for a changed number of buckets could keep the counters instead of requiring a recovery.
