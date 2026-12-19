# Report agent-14

Capabilities: `entropy-estimate`, `signal-statistics`, `file-signatures` (all P1).
Date: 2026-12-19. Validation: **NOT_RUN** (nothing compiled or executed; no cargo/rustc).

## Decisions

| Capability | Decision | Package | Runtime deps |
|---|---|---|---|
| entropy-estimate | CREATE | `crates/embedded-sec-entropy-estimate` | none |
| signal-statistics | CREATE | `crates/embedded-sec-signal-statistics` | none |
| file-signatures | CREATE (`infer` evaluated, WRAP/EXTEND rejected) | `crates/embedded-sec-file-signatures` | none |

Evidence and candidate comparisons are in `specifications/<capability>.md`
(crates.io API + docs.rs source views, 2026-12-19). Negative search results
are not proof of absence.

## Research summary

- entropy: `entropy` (f32, std), `approx_shannon_entropy` (no_std f32 via
  micromath, Shannon only), `rune-entropy` (alloc + std/libm, MSRV 1.88),
  `cleansh-entropy` (unconditional std), `oxicrypt-entropy` (90B noise-source
  pipeline, MSRV 1.95). No heap-free integer implementation with MCV
  min-entropy and bounded window profiles found. `libm` f32 path rejected
  (YAGNI); fixed-point only.
- signal: pieces exist separately (`embedded-stats-f32`, `no-std-moving-average`,
  `mov_ave`, `welford`, `p-square`, `hysteresis`, `integer-sqrt`), none integer,
  overflow-reporting and combined. `u128::isqrt` needs Rust 1.84 > MSRV 1.81,
  so a local digit-by-digit isqrt is used.
- file signatures: `infer` 0.22.0 is MIT and `no_std`, but lacks confidence,
  needs `alloc` for custom matchers, has no pcap/pcapng/UF2/Intel HEX/ESP/CBOR,
  checks only `MZ`, and has no inspection bound. `file-format` (std, MSRV 1.85)
  and `tree_magic_mini` (std, GPL data) unsuitable. Table written from cited
  public specs only; ESP header facts verified against ESP-IDF
  `esp_app_format.h` (magic 0xE9, 16 max segments, 24-byte packed header).

## Static self-review findings (fixed during review)

1. entropy `classify_regions`: match on `current.as_mut()` with a mutation of
   `current` in another arm restructured into `if let` + `continue` to avoid
   any borrow-checker doubt.
2. entropy `isqrt_u128`: overflow comment corrected (bound is
   `result < 2*b0`, sum `< 3*2^126`), same in signal `math.rs`.
3. entropy integration test: replaced an LCG block with an exactly derivable
   permutation block (`i*167 mod 256`), removing a non-derivable expectation.
4. entropy fixed-point test tolerance for log2(3)/log2(10) widened to 8 Q16
   units (2× the documented estimate) to avoid a fragile bound.
5. signal `RunningStats` variance: replaced `c * 2^16 / den` with a
   quotient/remainder `div_floor_q16`, raising the overflow limit from about
   2^24 to about 2^32 samples for full-scale 32-bit deviations; docs/spec
   updated to the corrected estimates (the first draft overstated the limit).
6. signal `MovingAverage::push`: removed a useless `i64::from(i64)` conversion.
7. signal `EdgeHistogram::counts`: explicit reborrow `&*self.counts` instead of
   relying on implicit `&mut`→`&` coercion through `&self`.
8. file-signatures: replaced the planned `find_all(out: &mut [Match])` +
   `MatchCount` with a lazy `Matches` iterator (no placeholder `Match`
   values needed); spec, lib exports and docs updated.
9. file-signatures `Rule`: manual `Debug` (does not rely on `Debug` for
   higher-ranked fn pointers); README sizes corrected (`Match` ~12 B,
   entropy `WindowEntropy` ~12 B on 32-bit).

Checked by reading: every `pub` item documented; no `unwrap`/`expect`/
unchecked slicing in library code (only `counts[usize::from(u8)]` on
`[_; 256]`); bounded loops; MSRV-sensitive APIs used are ≤ 1.81 (`let-else`,
`div_ceil` 1.73, `array::from_fn` 1.63, `partition_point` 1.52,
`core::error::Error` 1.81); no `is_none_or`, no let-chains; arrays > 32 use
manual `Default`; imports re-checked for unused/missing items; README,
examples and tests use the final API names.

## Unresolved issues / assumptions

- SP 800-90B §6.3.1 MCV formula paraphrased from memory of the publication
  (`p_u = min(1, p̂ + 2.576·sqrt(p̂(1−p̂)/(L−1)))`); must be re-verified against
  https://doi.org/10.6028/NIST.SP.800-90B.
- Fixed-point log2 error bound (< 2^-14) is an estimate, not a proof; tests
  use tolerances (8 units for log2, 66 units = 0.001 bit for entropy).
- Promotion/lifetime extension of `&[Rule::new(..)]` in `static`/`const`
  initializers and `&[]` in `const fn Identifier::new` assumed valid (standard
  const-context rules); confirm at compile time.
- `libfuzzer-sys` license `(MIT OR Apache-2.0) AND NCSA` is outside the
  allow-list; fuzz-only, never linked into the library → human review.
- proptest license recorded from crates.io metadata (file not inspected).
- pcap/pcapng citations refer to IETF drafts (draft-ietf-opsawg-pcap/-pcapng).
- `WindowPercentile` is O(N) per push; P² sketch deliberately not implemented.
