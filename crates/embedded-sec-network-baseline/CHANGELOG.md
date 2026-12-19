# Changelog

## Unreleased

- Follow-up (followup-01): README and docs/design.md give the `Deviations<M>` RAM figure as an unmeasured estimate range (`56 × M + 16` to `64 × M + 24` bytes, depending on pointer width and enum layout). Documentation only.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Baseline` (hosts by MAC/IP, services, protocols, new-host rate, missing-host timeout, suppression window), `BaselineMonitor<H, D>`, typed `Deviation`s, bounded `Deviations<M>` output with drop counter, fail-open dedup.
