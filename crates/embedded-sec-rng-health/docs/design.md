# Design

The full specification is `../../../specifications/rng-health.md`. This file records the reasoning behind it.

## Problem

Detect a stuck or badly degraded noise source while it runs, with the two tests of NIST SP 800-90B section 4.4 and
the start-up and failure rules of section 4.3.

## Non-goals

Entropy assessment, conditioning, DRBGs, hardware access, developer-defined tests, any claim of validation.

## Evidence of gap (checked 2026-12-23)

The comparison table is in the specification. The closest candidates are `littlecore-rng` 0.1.0 (alpha fixed, APT
cutoff left to the caller, no latch in the public tests, MSRV 1.99) and `oxicrypt-entropy` 0.28.0 (cutoff table for
two values of alpha and five entropy steps, MSRV 1.95). Both accept 8-bit samples only and tie start-up testing to
their own generators. Negative search results are not proof of absence. Decision: CREATE.

## Public API

`MinEntropy`, `FalseAlarmRate`, `Config`, `HealthMonitor`, `Readiness`, `Failure`, `Error`,
`MIN_STARTUP_SAMPLES`. The single tests are private: used alone they have neither start-up nor latch.

## Computing the proportion cutoff

A table would need one entry per entropy value and alpha, and no published table covers them. The cutoff is computed
instead. `src/upward.rs` holds numbers with a 64-bit mantissa and rounds every operation up.

**Direction.** Let `p` be the computed probability, `p >= 2^-H`. `P(X >= C)` grows with `p`, and all later steps round
up, so the computed tail `T(C)` is at least the exact one. The search goes from `C = W` down and stops before `T`
exceeds `alpha`. The result is therefore at least the exact cutoff. A higher cutoff means fewer false alarms and later
detection.

**Size of the error.** This is an estimate by hand, not a machine-checked proof.

| Step | Relative error |
|---|---|
| Digits of `H` after the 48th dropped | below 2^-48 in `p` |
| 48 factors and products, each within 2^-62 | below 2^-55 in `p` |
| Effect of `p` on the tail | at most `W <= 2^10` times that, below 2^-37.9 |
| `p^W` by squaring | below 2^-52 |
| Up to 1024 steps; `1 - p > 0.0137` for every accepted `H` (0.020 or more) | below 2^-47 |

The factor in the third row follows from `d P(X >= C) / dp = C P(X = C) / p`: the relative sensitivity is
`C P(X = C) / P(X >= C) <= C <= W`. Together the error is below 2^-37.

**Minimum of 2.** The counter starts at 1, so a cutoff of 1 would fail every window. For `H = 32` and
`alpha = 2^-20` the formula gives 1.

**Upper end.** `P(X = W) = 2^-(W H)`. If it exceeds `alpha`, no cutoff within the window works. A larger cutoff could
never be reached, so `Config::new` returns `EntropyTooLow` instead of building a test that cannot fail.

## The published formula and its correction

SP 800-90B footnote 10 gives `C = 1 + CRITBINOM(W, 2^-H, 1 - alpha)`. The counter of the test is
`B = 1 + Binomial(W - 1, p)`, because the first sample matches itself. UL's comment 10b on the publication gives
`C = 2 + CRITBINOM(W - 1, 2^-H, 1 - alpha)`; the jitterentropy library uses that form.

The corrected cutoff is the published one or one more: `P(Bin(W-1) >= C-1) >= P(Bin(W) >= C)` gives the lower bound
and `P(Bin(W-1) >= C) <= P(Bin(W) >= C)` the upper bound.

This crate uses the published form, because readers can check it against Table 2 of the standard and because the
difference is on the side of detection. The price is a false alarm rate above `alpha`. For `H = 8`, `alpha = 2^-20`,
`C = 13`: `P(Bin(511) >= 12)` is the sum of `P(Bin(512) = k) * k / (W p)` over `k >= 13`. With `W p = 2` and the terms
derived in the unit test `eight_bits_by_hand` that is
`6.5 * 1.600e-7 + 7 * 2.237e-8 + 7.5 * 2.913e-9 + 8 * 3.5e-10 = 1.22e-6`, against `alpha = 9.54e-7`.

The rate is at least `C / (W p)` times the tail `P(Bin(512) >= C)`, which the published formula compares with `alpha`,
and about that much if the first term dominates the tail. The factor is large when `p` is small. How far the rate
exceeds `alpha` also depends on how far that tail lies below `alpha`:

| `H` | `alpha` | `C` | False alarm rate per window | Rate / `alpha` |
|---|---|---|---|---|
| 8 | 2^-20 | 13 | 1.22e-6 | 1.3 |
| 16 | 2^-20 | 3 | `P(Bin(511) >= 2)`, about `130305 * 2^-32` = 3.0e-5 | 32 |
| 32 | 2^-40 | 2 | `P(Bin(511) >= 1)`, about `511 * 2^-32` = 1.2e-7 | 131000 |

A larger exponent helps only if it raises `C`. For `H >= 28.5`, `P(Bin(512) >= 2) <= 130816 * 2^-57 < 2^-40`, so `C = 2`
for every accepted exponent and the rate stays at `511 * 2^-H`; at `H = 28.5` that is 2^-19.5, above even 2^-20.

`Config::with_strict_proportion_cutoff` computes the smallest `C >= 2` with `P(1 + Bin(W - 1) >= C) <= alpha` instead:
14, 4 and 3 for the rows above. It is equal to the default cutoff `D` or one higher: `1 + Bin(W - 1)` is never below
`Bin(W)`, so `C >= D`, and `P(1 + Bin(W - 1) >= D + 1) = P(Bin(W - 1) >= D) <= P(Bin(W) >= D) <= alpha`, so `C <= D + 1`.

The publication is not consistent on this point. The text of section 4.4.2 defines `C` by `Pr(B >= C) <= alpha`, where
the procedure starts `B` at 1. Footnote 10 and Table 2 do not meet that condition in general. NIST's errata list (last
updated 2025-05-29) has two entries, for sections 5.2.4 and 6.3.1, and none for section 4.

## Invariants

- `is_operational()` and `Readiness::Operational` derive from one state, which is reached only by counting passed
  samples and left on the first failure.
- A failure is stored before it is returned, so ignoring the result does not lose it.
- A stuck source fails within `min(C_repetition, C_proportion) <= W <= 1024` samples, thus before start-up ends.
- Test state continues from start-up into operation, since the samples are consecutive.

## Choices the publication leaves open

- **No recovery without the caller.** Every failure is treated as persistent. The caller may restart and is
  responsible for limiting that; `failure_count` survives restarts for this purpose.
- **The sample that completes start-up** returns `Operational`. Section 4.3, requirement 4 lets start-up samples be
  used once the tests passed.
- **A sample that does not fit** is a latched failure rather than an ordinary error, because it shows that the monitor
  is testing something other than what was configured.
- **Both tests failing at once** is reported as a repetition failure.

## Resource limits (estimates)

`HealthMonitor` 60 bytes: configuration 28, state 8, tests 20, failure counter 4.

## Error model

`Error` for configurations, `Failure` for sources. Neither carries data.

## Dependencies and features

None at runtime. An optional `zeroize` dependency for the two retained samples was considered and left out; callers
with that requirement can call `restart()`, which overwrites them without a guarantee.

## Threat model

See the specification. The tests are no defence against an attacker who controls the samples.

## Open questions

- Whether `with_strict_proportion_cutoff` should be the default. It keeps `alpha` as a bound. The formula of footnote 10
  stays the default for now because users will compare the cutoffs with Table 2.
- Whether to add the `W - B >= C` check for binary sources, which finds a bias towards the other value in the first
  window. It doubles the false alarm rate of the test at most.
- Time and stack use of `Config::new` on an ESP32-S3.
