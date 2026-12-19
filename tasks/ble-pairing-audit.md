# Task ble-pairing-audit

- Capability: ble-pairing-audit (P2)
- Owner (agent id): agent-27
- Decision: CREATE (analysis/policy layer; no existing permissive no_std passive SMP analyzer found — see specifications/ble-pairing-audit.md)
- Package path: crates/embedded-sec-ble-pairing-audit/
- Files authored: Cargo.toml; src/{lib,error,pdu,model,session,policy,assess}.rs; tests/{parse_pdu,association_tables,public_api,proptest_never_panics}.rs; examples/assess_exchange.rs; fuzz/Cargo.toml, fuzz/fuzz_targets/smp_session.rs; README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (verbatim root copies), THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore (26 files); specifications/ble-pairing-audit.md; reports/agent-27.md
- Tests authored: all 25 IO capability pairs × legacy/SC against a cell-by-cell Table 2.8 transcription (direct + via PDUs); Tables 2.6/2.7 all 16 OOB/MITM combinations each; key sizes 0/6/7/15/16/17/255; reserved values in every field; truncation at every length for every defined code; trailing data; reserved/unknown codes; key-bearing PDUs expose kind + length only (exhaustive destructuring, Debug check, size bound); every failure reason; Security Request ignored/not met; CTKD with/without CT2; key distribution anomalies; keypress; direction/sequence anomalies; findings capacity 0/1; proptest (bytes, sequences, structured exchanges); fuzz target.
- Static review findings: see reports/agent-27.md.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: validation phase (commands in docs/validation.md); compare against captures of own test devices (not committed); consider BR/EDR SMP and Core v6.0 delta review.
