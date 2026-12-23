# embedded-sec-auth-throttle

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Limits online guessing against a device's own login, PIN entry or pairing surface. The caller reports "an
attempt is about to be checked" and "it succeeded"; the crate answers whether the attempt may take place, how
long to wait, and which 128 bytes to store so that a power cycle changes nothing. Defensive use only.

**It never sees a credential.** It compares, hashes, stores and generates none, reads no clock, does not sleep
and does not touch storage.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |

## Example

```rust,ignore
use embedded_sec_auth_throttle::{Limits, Now, StoredState, Throttle};

const PANEL: usize = 0; // bucket index, here one per interface

// At boot. On an error, choose a `Recovery` explicitly.
let (slot, state) = StoredState::<2>::decode_newest(&slot_a, &slot_b)?;
let mut throttle = Throttle::restore(Limits::default(), state, Now::uptime(uptime_ms));

// For every attempt: count, store, and only then check.
let permit = throttle
    .begin(PANEL, Now::uptime(uptime_ms))?              // Err: how long to wait
    .persist_with(|record| flash_write(record.as_bytes()))?; // Err: no permit
if device_checks_the_credential() {
    throttle.record_success(permit)?.persist_with(|record| flash_write(record.as_bytes()))?;
} else {
    permit.fail(); // optional: dropping the permit means the same
}
```

`examples/guarded_login.rs` shows boot, two storage slots and recovery.

## Why the order matters

If the failure is recorded after the comparison, an attacker who sees no success cuts the power before the
write and has unlimited tries. Here the attempt is counted as failed and stored first; only a success takes it
back.

| What happens | Effect |
|---|---|
| Power cut before or during the write | not stored, but nothing was checked either |
| Power cut after the write | a failure |
| The write fails, or the caller drops the `PendingWrite` | no permit, counted in memory |
| The permit is dropped or leaked | a failure |
| The success is not stored | a failure after the next reboot |

A permit can be neither copied nor cloned. For asynchronous storage, write `pending.record()` and then call
`confirm_persisted()`. **That call is a promise**: without a completed write the flaw is back.

If the storage fails for good, nobody gets a permit any more. That is intended; plan another way in for the
administrator.

## Policies

After `free_attempts` failures each further attempt waits, measured from the start of the last one: doubling up
to a limit, or by a table. `lockout_after` locks until `administrative_reset`. Policies that never delay are
rejected.

| Preset | Free | Delays | Lockout | Source of the lockout |
|---|---|---|---|---|
| `Policy::ONLINE_GUESSING` | 5 | 30 s doubling to 1 h | 100 | NIST SP 800-63B-4, section 3.2.2: no more than 100 consecutive failures |
| `Policy::LOCAL_PIN` | 3 | 30 s doubling to 1 h | 10 | the same, section 3.2.10: no more than 10 for activation secrets |

`Limits::default()` uses `ONLINE_GUESSING` for each bucket, and for all buckets together ten free attempts, then
30 seconds, then one minute after every failure, and a lockout at 100. `with_total_limit` adds a limit that
successes do not clear; the owner's typing errors use it up as well, and reaching it locks every bucket.

Both NIST limits count failures against one authenticator of one account, not per interface. If several buckets
check the same short PIN, `LOCAL_PIN` per bucket is not enough: eight buckets allow 80 guesses. Use
`Limits::new(Policy::LOCAL_PIN, Policy::LOCAL_PIN)`.

ETSI EN 303 645 V3.1.3, provision 5.1-5, requires a mechanism that makes brute-force attacks over network
interfaces impracticable. This crate can be part of one. Using it does not establish conformity with either
document.

### How many guesses are left?

`guesses_within` computes it with integers. For the default limits, without a success in between:

| Buckets | 1 hour | 1 day | ever |
|---|---|---|---|
| 1 | 11 | 34 | 100 |
| 2 | 22 | 68 | 100 |
| 8 | 70 | 100 | 100 |

100 guesses hit a random 4-digit PIN with a chance of 1 in 100 and a random 6-digit PIN with 1 in 10,000. PINs
chosen by people are easier to guess than that. **Every login of the owner in the same bucket clears that
bucket's failures** and gives an attacker a new count there; `with_total_limit` bounds this.

## Buckets, and locking out the owner

Whoever can fail on purpose can make others wait. A lockout trades guessing for denial of service, and no
setting avoids both.

- **With one credential**, use one bucket per interface (1 to 8), so that failures from the network do not slow down
  the panel.
- **With several accounts, never let two of them share a bucket.** A success clears the whole bucket. Someone with an
  account of their own could guess the administrator's password twice, log in as themselves, and repeat without ever
  waiting. Use one bucket per account, the same one on every interface, and one more for unknown user names. If there
  are more accounts than buckets, set `with_total_limit`; it is the only limit that successes do not clear. The
  price: anyone who fails that often locks every account until an administrative reset.
- **With a bucket for unknown user names, do not use `Limits::default()`.** Nobody can succeed in that bucket, so its
  failures stay in the global sum. After 100 mistyped or invented names, however far apart, every account is locked
  until an administrative reset. Use a global policy without lockout; the lockout per bucket still limits the
  guesses at each account to 100. The global delay stays at its longest value once the sum is high. Different
  answers for this bucket and for a real account can also reveal which names exist.
- **A lockout per bucket can be forced too.** With the defaults 100 failures lock one bucket after 3.7 days at the
  earliest. An attacker who can use all eight buckets reaches the global lockout after about two hours. Only a
  policy without lockout avoids a permanent lock.
- The global policy covers the sum of all buckets. Without it, an attacker who can choose the bucket, for example
  through a spoofable address, gets the full number of guesses in each. It also makes the owner wait: with the
  defaults one minute at most after an attacker's attempt.
- The global lockout after 100 failures locks **everybody** out. It follows the number in SP 800-63B-4 for
  buckets that share one credential. If availability matters more, build `Limits` with a global policy without
  lockout, and make up for it with a longer credential.
- There is no table per address, because an attacker could fill it.
- `administrative_reset` needs a path that this throttle does not guard, such as physical access together with a
  separate credential.

## Time

Pass uptime from a monotonic 64-bit counter. A reboot starts every running wait again in full, so power cycling
only makes it longer. An impatient owner who restarts the device waits longer too.

With a **trustworthy** wall clock, at the attempt and after the reboot, the time in between is credited. A forged
clock would end the wait, so do not pass unauthenticated network time. Within one boot the wall clock is ignored.

**Read the uptime for every call, while holding the throttle's lock.** If uptime goes backwards, for example because
a 32-bit counter wrapped, the current waits start again from the new value, and a later forward jump cannot be told
from real time. A time stamp taken when a connection was opened therefore ends waits early: after one call with a
reading from an hour ago, the next correct reading looks like an hour of waiting.

## Stored state

One record has 128 bytes: counters, a sequence number and a CRC-32. The layout is in the specification.

- **The checksum is no protection against an attacker.** Whoever can write the storage can clear the counters.
  Use flash encryption or a protected storage area if that matters.
- **Rollback**: an older copy is valid too. If the device has a monotonic counter, advance it to
  `record.sequence()` inside the write closure, after the record, and pass its value to `require_sequence`. Such
  counters often have few steps, and every attempt uses one.
- **Use two slots or a power-fail-safe store.** With a single flash sector, a power cut between erase and write
  leaves no state at all. An attacker can repeat that: with `LongestDelay` the count then starts at zero each time,
  no lockout is ever reached, and one guess per longest delay and bucket remains (24 per day with the defaults).
- With two slots, change to the other slot only after a write that succeeded. After an error write to the same slot
  again, because the other one holds the last good record.
- Decoding reports erased flash, damage, unknown versions and another bucket count as different errors. Then
  choose:

| `Recovery` | Meaning | Use |
|---|---|---|
| `FirstBoot` | no failures | only if provisioning data says that the device was never used; erased flash alone does not prove it |
| `LongestDelay` | the longest wait before every attempt, until a success in that bucket | damaged or missing state, if the owner must be able to get in |
| `Locked` | refuse everything | damaged state, if there is an administrative path |

`LongestDelay` counts from zero, so a lockout that had been reached is gone. Until every bucket has had a success, the
global policy uses its longest delay too, also after each reboot. An unused bucket keeps it that way.

After a recovery write `throttle.record()` to both slots, so that no older copy wins later. **Begin with a slot that
`StoredState::decode` still accepts, if there is one.** In the other order, a power cut between the two writes brings
that older state back.

### Flash wear

One write per attempt, one more for a success, none for a refused attempt.

- Failures: with the default delays and without a success in between, one bucket causes at most 34 writes on the
  first day, and the lockout ends it at 100. A policy of one hour per failure without lockout allows 24 writes per
  day, about 8,760 per year. In two alternating sectors that is 4,380 erase cycles per sector and year, or about 23
  years at 100,000 cycles. That number is a common rating, not a guarantee; check the data sheet.
- Successes are not throttled. Someone with a valid credential who logs in once per second causes two writes per
  second and uses up two such sectors in about 28 hours. Limit the login rate of valid users, or use a store that
  spreads writes. Appending 128-byte records to a 4 KiB sector needs one erase per 32 writes.

## Resource use (estimates, not measurements)

- `Throttle<B>`: about 115 bytes plus 40 per bucket, so about 275 bytes for four buckets.
- `begin` and `record_success`: one 128-byte record on the stack and about 1,000 shift steps for the CRC.
- No heap, no recursion; loops run over at most 8 buckets, 128 bytes or one delay table.

## Limitations and unsupported cases

- Attempts that bypass the crate are not counted. Guard every path that leads to the same credential, also debug
  consoles and pairing modes.
- No protection against offline guessing on extracted data, against code running on the device, or against fault
  injection.
- A record holds one `Throttle`. Use a permit only with the throttle that issued it.
- `PendingWrite` keeps the order of writes only if each record is written before it is dropped.
- A later firmware with another number of buckets cannot read old records and has to use a `Recovery`.
- Changed policies apply to stored counts at once; delays are computed, not stored.
- Refusals tell an attacker how long to wait. SP 800-63B-4 recommends telling the user.

## Reused crates vs. new code

All code is new and has no runtime dependencies. Rate limiters such as `governor` or `throttle-machines` admit
calls at a constant rate and know neither failures nor lockouts. `trussed-auth-backend` keeps a PIN retry counter,
but as part of a PIN store. See the specification for the comparison.

## License

Licensed under either of MIT or Apache-2.0 at your option.
