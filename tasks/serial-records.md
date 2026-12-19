# Task serial-records

- Capability: serial-records (P1) — bounded serial log framing and diagnostics
- Owner (agent id): agent-17
- Decision: CREATE (line framer, redaction, diagnostics, SLIP decoder from RFC 1055) + WRAP (`cobs` 0.4 streaming `DecoderState`, optional feature `cobs`)
- Package path: crates/embedded-sec-serial-records/
- Files authored: 27 in the package (Cargo.toml, src/{lib,error,line,redact,diag,frame,slip,cobs_stream}.rs, tests/{line_framing,frame_decoders,properties}.rs, examples/uart_log.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/{line_framer,frame_decoders}.rs, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore) + specifications/serial-records.md
- Tests authored: unit tests per module (all delimiters, CR|LF across chunks, truncate/split at N-1/N/N+1, poll contract, flush, seq/timestamps, UTF-8 flag, redaction incl. across split, redacting Debug, byte classes, baud heuristic, traffic gaps/regressions/rate, SLIP RFC 1055 escapes/abort/overflow/unsynced, COBS hand-derived vectors/invalid/overflow); integration: every two-way split of a synthetic boot log, byte-by-byte, truncation never leaks discarded secret, SLIP/COBS chunk invariance; proptest chunk invariance + redaction mask-only; two fuzz targets
- Static review findings: see reports/agent-17.md
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile with and without `--features cobs` at Rust 1.81; confirm `cobs` 0.4 + `thiserror` 2 build no_std at MSRV; calibrate baud heuristic threshold on hardware
