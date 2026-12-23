# reviewer-41 — independent static review of embedded-sec-auth-throttle

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run; no
state-changing git commands. Every compile statement is an **estimate**.

## Result

| Kind | Count |
|---|---|
| Compile errors | 0 found |
| Errors in the library logic | 0 found |
| Wrong or unsafe guarantees and guidance | 3 fixed (one of them also in the example) |
| Missing warnings | 4 added |
| Tests added | 4, and 2 assertions |

## Findings

1. **`src/clock.rs`, `Now::uptime`; invariants in `docs/design.md` and the specification — fixed (documentation), open
   (code).** The text said that uptime going backwards never shortens a wait, and that the permit bound holds while the
   clocks are not ahead of real time. Counterexample: three failures at uptime 10 s, wait 1 s; `check` with a reading
   of 1 s moves the start of the wait to 1 s; `check` at 10 s again is allowed at once. A caller that takes the time
   when a connection is opened gives an attacker this for every wait. The property test does not see it because its
   clock never catches up. The code cannot tell an outdated reading from a wrapped 32-bit counter; the alternatives are
   in the open questions of `docs/design.md`.
2. **`src/record.rs`, `decode_newest`; `examples/guarded_login.rs`, `boot` — fixed.** "Write the recovery to both slots"
   gave no order. With an older valid record in one slot and an intact but unusable newer one in the other, writing the
   unusable slot first and losing power leaves the older state as the valid one. Its lower count is then used and the
   chosen `Recovery` is lost. The slot that still decodes has to be written first; every cut then leads either to the
   same error again or to the recovered state.
3. **README, bucket for unknown user names — fixed.** Nobody can succeed in it, so its failures never leave the global
   sum. With `Limits::default()` 100 wrong names, over any period, lock every account until an administrative reset.
   This is the part that the coordinator's change missed; the change itself is right.
4. **Warnings added:** eight buckets with `LOCAL_PIN` allow 80 guesses at one PIN, above the 10 of SP 800-63B-4 section
   3.2.10; `LongestDelay` with a single slot and repeated power cuts never reaches a lockout; the total limit locks all
   buckets; after a failed write the slot must not change. Also stated: how soon each lockout can be forced.
5. **Small:** `compile_fail` now names E0277 (compared on nightly only); 100,000 / 4,380 is about 23 years, not 22.

## Checked without a finding

- Overlapping, dropped and stale permits; failed and ignored writes; success or reset that is not stored; saturated
  counters; reboots at any point of an attempt; wall-clock credit only for waits from before the boot.
- Record layout against the table, CRC-32/ISO-HDLC parameters, canonical decoding, B = 1 and B = 8, inline `const`
  assertion (stable since 1.79).
- `guesses_within`: an upper bound for one and several buckets. README table, presets and all test values recalculated.
- Borrows of `match` on `begin`, of the storage closures, and of the example.
- Requirements against the published texts of SP 800-63B-4 and EN 303 645 V3.1.3.

## Open

- Finding 1 in the code. A decision between wrapped counters and outdated readings is needed.
- Two slots with equal sequence numbers and different content, possible only after saturation: the first is used.
- `tasks/auth-throttle.md` still counts 57 integration tests; there are now 61. Outside this review's files.
- CRC values of torn records in the tests were not calculated; `libfuzzer-sys` was not checked against its source.

Compile confidence (estimate): high.
