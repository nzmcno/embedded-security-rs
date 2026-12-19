# Task capture-records

- Capability: capture-records (P0) — bounded capture metadata records and streaming format adapters
- Owner (agent id): agent-04
- Decision: CREATE (no existing no_std, allocation-free classic pcap writer into caller buffers; see `specifications/capture-records.md`)
- Package path: `crates/embedded-sec-capture-records/`
- Files authored: Cargo.toml; src/{lib,error,linktype,time,header,sink,writer,reader,meta}.rs; tests/pcap_roundtrip.rs; examples/chunked_pcap.rs; fuzz/{Cargo.toml,fuzz_targets/pcap_reader.rs,fuzz_targets/meta_decode.rs}; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, THIRD_PARTY_NOTICES.md, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md
- Tests authored: unit tests in every module (hand-derived header/record/metadata bytes, boundaries, truncation at every length, limits, fusing, redacting Debug); integration round trips for 4 header variants, hand-built BE file, sink errors; proptest (reader never panics, write→read round trip); 2 fuzz targets
- Static review findings: see `reports/agent-04.md`
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile and run the commands in `docs/validation.md`; interoperability check of example output with an independent pcap reader
