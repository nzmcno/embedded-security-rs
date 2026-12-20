# Task secure-boot-verify

- Capability: secure-boot-verify (P2, follow-up of `firmware-verification-adapter`)
- Owner (agent id): agent-26
- Decision: WRAP — new package adapting ESP Secure Boot v2 blocks to RustCrypto `rsa` 0.9.10 (RSA-3072-PSS) and `p256` 0.13.2 (ECDSA P-256, optional), with `sha2` 0.10 and `subtle` 2.5. No new cryptography.
- Package path: `crates/embedded-sec-secure-boot-verify/`
- Files authored: 30 in the package (Cargo.toml, src/{lib,error,crc,layout,hashing,verify,assemble,rsa_pss,ecdsa_p256}.rs, tests/{wycheproof_rsa_pss,wycheproof_ecdsa_p256,structural,properties}.rs, tests/common/{mod,wycheproof}.rs, examples/verify_dump.rs, fuzz/Cargo.toml, fuzz/fuzz_targets/verify_block.rs, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore) plus `specifications/secure-boot-verify.md`, this file and `reports/agent-26.md`.
- Tests authored: 29 unit tests; 31 integration tests (Wycheproof RSA-PSS-3072 tcIds 1, 2, 7, 8, 73 valid / 62, 67, 71, 99, 102, 108 invalid through BE and ESP-block paths; Wycheproof P-256 tcIds 1, 61, 62 valid / 4, 12, 19 invalid; structural/policy ordering; eFuse 32/16-byte digests; trusted-slot selection); 6 proptest properties; 1 fuzz target.
- Static review findings: see `reports/agent-26.md`.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: validation phase — run `docs/validation.md` commands; verify an `espsecure`-signed RSA image and an ECDSA P-256 image to confirm byte order and the `R`/`M'` convention; then consider defaulting `check_rsa_precomputed` to true.
