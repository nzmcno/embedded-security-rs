# Changelog

## Unreleased

- MCV upper bound `p_u` now rounds every fixed-point step up (ceil p̂,
  ceil variance, ceil square root, ceil z-scaling) so truncation can never
  make the bound less conservative than SP 800-90B §6.3.1; raised by
  reviewer-10. `p_upper_q32` for 256 distinct bytes is now 59995325
  (was 59995324). The final `-log2` still truncates (a few Q16 units,
  documented). Tests `mcv_bound_rounds_up`, `isqrt_ceil_values`. Not run.

## 0.1.0 — unreleased

- Initial experimental source (agent-14). Not compiled, tests not run, hardware compatibility unverified.
