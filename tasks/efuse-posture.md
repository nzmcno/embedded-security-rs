# Task efuse-posture

- Capability: efuse-posture (P1) - interpret supplied ESP32-S3 eFuse BLOCK0 words into a typed security posture with cited findings
- Owner (agent id): agent-25
- Decision: CREATE (gap: esp-hal 1.3.0 `efuse` is an on-chip, unsafe, unstable hardware accessor with only a `flash_encryption()` bool; espflash 4.7.0 is a `std` serial tool without findings; no crate interprets supplied BLOCK0 words into posture/findings)
- Package path: crates/embedded-sec-efuse-posture/
- Files authored: Cargo.toml; src/{lib,error,chip,table,block0,purpose,posture,finding,assess,report}.rs; tests/{common/mod,fixtures,findings,extraction,properties}.rs; examples/posture_report.rs; fuzz/{Cargo.toml,fuzz_targets/decode_block0.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore (30 files); specifications/efuse-posture.md
- Tests authored: ~82 (#[test] + 5 proptest properties) + 1 doc test + 1 fuzz target. Hand-derived fixtures (factory-fresh, hardened release with zero findings, development mode), CSV restatement per row, 192-bit single-bit sweep, bit-31/word boundaries, SPI_BOOT_CRYPT_CNT 0/1/3/7 (and all 8 values), every finding EFP-001..021 on and off, unknown purposes 12..15, unsupported chips, length 0/23/24/25, worst case 33 findings, proptest totality.
- Static review findings: see reports/agent-25.md (fixed: ambiguous `assess` intra-doc links, worst-case bound 34 -> 33, proptest match arms wrapped in blocks, panic-free `to_le_bytes`).
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile/test per crates/embedded-sec-efuse-posture/docs/validation.md; compare decoded fields with `idf.py efuse-summary` on an authorised ESP32-S3 board; confirm the two JTAG open questions.
