# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Reader: fixed header, magic cookie, option iterator with overload, typed option views, `OptionSummary`.
- Analysis: `analyze`, `analyze_segment`, `Policy`, `Report<N>`, `Finding`, `ServerTable<S>`.
- Static review (reviewer-05): `read_options` iterates with `for item in options.by_ref()` instead of `while let` (avoids `clippy::while_let_on_iterator`; no behaviour change).
