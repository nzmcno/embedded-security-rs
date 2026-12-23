# Report agent-44 — auth-throttle

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| auth-throttle (P2) | CREATE `embedded-sec-auth-throttle` | crate, `specifications/auth-throttle.md`, `tasks/auth-throttle.md` |

No crate found combines `no_std`, growing delays, a power-cut-safe order and a persisted format. The comparison with
versions, licences and what was read is in the specification.

## Sources read

- NIST SP 800-63B-4 (July 2025), HTML edition: section 3.2.2 (no more than 100 consecutive failures; waits of, for
  example, 30 seconds up to an hour), section 3.2.10 (no more than 10 for activation secrets), section 3.1.3.
- ETSI EN 303 645 V3.1.3 (2024-09), page 14, provision 5.1-5. It covers **network interfaces** and has an exception for
  resource constraints; the documentation says so.
- Published sources of `trussed-auth-backend`, `throttle-machines`, `reliakit-ratelimit`, `latchkey` and
  `durian-throttle` (parts), `governor` and `leaky-bucket` crate roots on docs.rs. The other rows rest on crates.io
  metadata.
- proptest 1.12.0 macros in the local registry.

## Decisions the task left open

- The permit is released by the storage write (`PendingWrite::persist_with`), not returned next to the state.
- The global budget is the sum of the buckets' failures, not a separate counter.
- `Recovery::LongestDelay` marks buckets as "history unknown" instead of inventing a count.
- One sequence number serves the two storage slots and the optional monotonic counter.
- The default global delay stops at one minute, so that an attacker on one interface holds up the owner on another
  only briefly. The global lockout at 100 stays, for buckets that share a credential.
- First delays under one second and more than 100 free attempts count as "never delays" and are rejected.
- A lockout without any delay before it is not offered.

## Static self-review

Every file was re-read for imports, borrows, exhaustive matches, const evaluation, integer types and MSRV 1.81. Expected
values were derived by hand; the derivations are in comments. The state machine tests were traced step by step.

Changed on the way:

1. `confirm_persisted` lost its `#[must_use]`: it would have warned for changes whose result is `()`.
2. `Throttle::recover` names the bucket count explicitly instead of relying on inference.
3. The CRC is checked before the version. In the first draft a torn write could look like an unknown version.
4. `decode_newest` no longer falls back to the older slot if the other one is an intact record of another version.
5. Size estimates in README and specification corrected.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: the inline `const { assert!(..) }` with a const parameter, moving a
  `Permit` out of a match on `begin` while the throttle is used again in the same arm, and closures that borrow the
  storage inside `persist_with`.
- The permit bound rests on a proof sketch (`docs/design.md`) and an unexecuted property test.
- A caller can defeat the order by calling `confirm_persisted()` without a write, or by checking the credential without a
  permit. The types cannot prevent that.
- A permit cannot prove which throttle issued it, and it does not expire.
- Successful logins are not throttled, so a valid user can wear out flash. Documented with numbers.
- 100,000 erase cycles is a common rating taken as an assumption, not from a data sheet.
- Changing the number of buckets in a firmware update makes old records unusable.
- The `libfuzzer-sys` licence is unverified at an exact version.
