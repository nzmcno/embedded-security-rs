# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Wire-format reader: header, names with bounded compression, lazy section iterator, typed rdata (A, AAAA, NS, CNAME, PTR, MX, TXT, SOA, SRV, OPT).
- Analysis: `analyze`, `Policy`, `Report<N>`, `Finding`, `RcodeStats`, advisory label entropy estimate.
- Static review (reviewer-05): `tests/messages.rs` spells out `collect::<Result<Vec<_>, _>>()` (inference hardening; no behaviour change).
