# Task pcapng-stream

- Capability: pcapng-stream (P1) — bounded pcapng block parsing and unknown block handling, plus a minimal writer.
- Owner (agent id): agent-10
- Decision: CREATE (no no_std / allocation-free pcapng crate found; pcap-parser 0.17.0 is std + Vec-based). Classic pcap excluded (agent-04, `embedded-sec-capture-records`).
- Package path: `crates/embedded-sec-pcapng-stream/`
- Files authored (29 in package + this task + `specifications/pcapng-stream.md` + `reports/agent-10.md`):
  - `Cargo.toml`, `.gitignore`, `README.md`, `AGENTS.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE-MIT`, `LICENSE-APACHE` (copied from root), `THIRD_PARTY_NOTICES.md`
  - `src/{lib,error,endian,options,nrb,time,blocks,parser,writer}.rs`
  - `tests/{common/mod,roundtrip,malformed,streaming,properties}.rs`
  - `examples/summarize.rs`
  - `docs/design.md`, `docs/validation.md`
  - `fuzz/Cargo.toml`, `fuzz/fuzz_targets/parse_blocks.rs`
- Tests authored: 48 unit tests (all modules), 38 integration tests (round trip LE/BE incl. every block type, 24 malformed/boundary cases, 5 streaming), 5 proptest properties (never panic on arbitrary/prefixed/mutated input for slice and stream readers; writer→reader round trip), 1 fuzz target. Known-answer vectors (SHB LE/BE, IDB with `if_tsresol`) are hand-derived from draft-ietf-opsawg-pcapng-06 section 4.1/4.2 layouts.
- Static review findings: see `reports/agent-10.md` (ambiguous elided lifetimes in three body parsers, derived `Debug` leaking bytes on iterators and `SliceReader`, borrow conflict in a test helper, wrong `NeedMore` expectation, a non-malformed "truncated option" vector — all fixed).
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run the commands in `crates/embedded-sec-pcapng-stream/docs/validation.md` (tests, clippy, no_std target builds incl. xtensa-esp32s3-none-elf, MSRV 1.81, fuzz); interop check against dumpcap/tshark with synthetic files; decide on lenient option parsing and SHB-skip recovery (open questions in `docs/design.md`).
