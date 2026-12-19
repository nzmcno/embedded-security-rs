# embedded-sec-entropy-estimate

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

> **Statistical estimates, not cryptographic guarantees.** Every value
> describes the bytes you supplied. High entropy does not prove encryption or
> randomness; low entropy does not prove plaintext. Nothing here qualifies an
> entropy source for a cryptographic RNG.

Integer-only, allocation-free entropy statistics over supplied bytes for
authorized, defensive triage of firmware images, memory dumps and other
artifacts on small devices or hosts: Shannon entropy (bits/byte), a
chi-square statistic against the uniform distribution, the simple
most-common-value min-entropy estimate (paraphrasing NIST SP 800-90B §6.3.1),
and sliding-window entropy profiles with low/medium/high region
classification. No floating point and no `libm` are needed.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |
| MSRV | 1.81 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API change today |
| `std` | no | implies `alloc`; reserved; no API change today |

## Example

```rust,ignore
use embedded_sec_entropy_estimate::{
    classify_regions, entropy_profile, shannon_entropy, ClassThresholds, EntropyBits,
    Region, WindowConfig, WindowEntropy,
};

let data: &[u8] = &[0xFF; 4096];
let h = shannon_entropy(data)?;                 // EntropyBits (Q16.16), here 0.0000
let cfg = WindowConfig::new(1024, 512)?;
let mut windows = [WindowEntropy::EMPTY; 16];
let s = entropy_profile(data, cfg, &mut windows);
let t = ClassThresholds::new(EntropyBits::from_milli_bits(2_000), EntropyBits::from_milli_bits(7_500))?;
let mut regions = [Region::EMPTY; 8];
let r = classify_regions(&windows[..s.written], t, &mut regions);
```

See `examples/region_triage.rs`.

## Numeric precision

- Values are unsigned Q16.16 (`EntropyBits`), resolution 2^-16 bits.
- `fixed::log2_q16` uses repeated squaring; powers of two are exact and
  `log2(2x) - log2(x)` is exactly 1.0. Error estimate (not proven): < 2^-14.
- Exact known answers: all-equal input → 0; every byte value equally often → 8;
  2^k equally frequent values → k. Other values: estimated error < 2^-12
  bits/byte; tests use a 0.001-bit tolerance.
- Chi-square is exact integer arithmetic, floor-rounded to Q16.16.
- MCV uses Q32 probabilities, an integer square root and `2.576 = 2576/1000`.

## Resource use (estimates, not measurements)

- `ByteHistogram`: 2 056 bytes (256 × `u64` + total). Free functions build one
  on the stack.
- `entropy_profile`: one histogram (~2.1 KiB stack); O(n) histogram updates
  plus 256 fixed-point logarithms (16 iterations each) per written window.
- `WindowEntropy`: ~12 bytes on 32-bit targets (~24 on 64-bit); `Region`:
  ~24 bytes on 32-bit targets (~40 on 64-bit).
- No heap, no recursion.

## Limitations and unsupported cases

- Plug-in (empirical) entropy is biased low for small samples: 256 random
  bytes typically score ≈ 7.2 bits, 4 KiB ≈ 7.95. Choose window sizes and
  thresholds together.
- No p-values, no SP 800-22 / SP 800-90B test batteries, no non-IID
  estimators, no bit-level or Markov estimators.
- Region boundaries are window-granular and may overlap when `step < window`.
- Counts saturate at `u64::MAX` (unreachable in practice).
- The SP 800-90B formula is paraphrased; re-check against the publication
  before relying on the numbers.

## Reused crates vs. new code

All code is new (CREATE). Considered: `entropy`, `approx_shannon_entropy`,
`rune-entropy`, `cleansh-entropy`, `oxicrypt-entropy` (see
`docs/design.md`); none provide a heap-free integer implementation with
min-entropy and bounded window profiles at MSRV 1.81.

## License

Licensed under either of MIT or Apache-2.0 at your option.
