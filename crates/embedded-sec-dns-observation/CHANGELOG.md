# Changelog

## Unreleased

- Tests/docs (followup-02): hand-derived error bound for `log2_q10` (`1024·log2(x) − 1.0451 < result ≤ 1024·log2(x)` for `x < 2^17`) documented on the function. It proves strict monotonicity on 1..=255. `log2_non_powers_are_close` now checks six hand-computed references (x = 3, 5, 10, 63, 100, 255) with a one-LSB tolerance. New tests `log2_within_derived_bound_over_label_range` (against `f64::log2`) and `log2_monotonic_over_label_range` (non-strict and strict). No behaviour change.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Wire-format reader: header, names with bounded compression, lazy section iterator, typed rdata (A, AAAA, NS, CNAME, PTR, MX, TXT, SOA, SRV, OPT).
- Analysis: `analyze`, `Policy`, `Report<N>`, `Finding`, `RcodeStats`, advisory label entropy estimate.
- Static review (reviewer-05): `tests/messages.rs` spells out `collect::<Result<Vec<_>, _>>()` (inference hardening; no behaviour change).
