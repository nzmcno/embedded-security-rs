# Task rfid-format-inspect

- Capability: rfid-format-inspect (P1)
- Owner (agent id): agent-16
- Decision: CREATE (PORTABLE_NO_STD; acquisition needs EXTERNAL_HARDWARE ISO/IEC 14443 Type A reader)
- Package path: `crates/embedded-sec-rfid-format-inspect/`
- Files authored: Cargo.toml, src/{lib,error,atqa_sak,uid,ats,family,assess}.rs, tests/{assess,robustness}.rs, examples/inventory_record.rs, fuzz/{Cargo.toml,fuzz_targets/parse_ats.rs,fuzz_targets/assess.rs}, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore (25 files); spec `specifications/rfid-format-inspect.md`.
- Tests authored: unit tests (ATQA codings, SAK bits, UID lengths/kinds/redaction, BCC hand-derived, cascade assembly 1/2/3 levels and errors, ATS full/defaults/malformed/trailing, FSC table, FWT/SFGT hand-derived, family hints per SAK, legacy flag); integration tests for each finding family, clean Type 2 and layer-4 cases, no UID leakage; proptest invariants; 2 fuzz targets.
- Static review findings: see `reports/agent-16.md` (fixed: `Some(&array)` → `Some(&array[..])` in tests, explicit lifetime copy in `take_interface_byte`, rustdoc link disambiguation `fn@crate::assess`).
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: run commands in `docs/validation.md`; verify single-size UID first-byte table, FSCI 9–12 and AN10833 SAK table (0x19, 0x10/0x11, 0x28/0x38) against current documents.
