# Task firmware-metadata

- Capability: firmware-metadata (P0) - read-only ESP app image metadata parsing
- Owner (agent id): agent-09
- Decision: CREATE (gap: no no_std read-only parser with findings; espflash std/MSRV 1.95, esp-bootloader-esp-idf device-bound)
- Package path: crates/embedded-sec-firmware-metadata/
- Files authored: Cargo.toml; src/{lib,error,header,image,app_desc,region,finding,assess}.rs; tests/{common/mod,parse,assess,robustness}.rs; examples/inspect_image.rs; fuzz/{Cargo.toml,fuzz_targets/parse_image.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore; specifications/firmware-metadata.md
- Tests authored: ~50 (unit + integration + proptest), hand-derived checksum KAT (0xEB), every finding variant, every-prefix truncation, fuzz target
- Static review findings: see reports/agent-09.md (fixed: ambiguous intra-doc links to `assess`, feature-gated doc link, 32-bit-host assumption in a test, example coercion)
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile/test per docs/validation.md; compare against `esptool image_info` on a real ESP32-S3 build
