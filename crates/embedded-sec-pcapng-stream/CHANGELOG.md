# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- pcapng block reader: `SliceReader` (lazy, fused) and `StreamParser` (incremental, `NeedMore(total)`), both allocation-free with `Limits` and a const-generic interface table.
- Typed views for SHB, IDB, EPB, SPB, NRB, ISB, DSB (type/length only) and unknown/custom blocks; redacting `Debug`.
- `if_tsresol`/`if_tsoffset` timestamp conversion to nanoseconds with overflow checks.
- Little-endian writer for SHB, IDB (optional `if_tsresol`) and EPB.
- Unit, integration, property tests and a fuzz target (authored, not run).
- Static review (reviewer-01, 2026-12-19): property test SPB fixture made valid before mutation; MSRV validation command no longer runs proptest-dependent tests at 1.81.
