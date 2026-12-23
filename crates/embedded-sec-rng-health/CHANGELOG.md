# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `HealthMonitor`: repetition count test, adaptive proportion test, start-up phase, latched failure.
- `Config`: cutoffs computed with integers from min-entropy and false alarm rate.
- Documentation after independent review: how far the false alarm rate of the proportion test can exceed `alpha`,
  read rate of the ESP32-S3 RNG register, iterators that panic or never end.
- `Config::with_strict_proportion_cutoff`: a proportion cutoff that counts the first sample of a window, so that the
  false alarm rate per window stays at or below `alpha`.
