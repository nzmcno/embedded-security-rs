# Report agent-08

Capabilities: audit-findings, audit-records, scope-policy (all P0, decision CREATE).
Validation: NOT_RUN. Nothing was compiled or executed.

## Research (2026-12-19, crates.io API + upstream manifests/lib.rs)

- audit-findings: serde-sarif 0.8.0 (std, serde_json, no redaction), sarif_rust 0.3.0, emjson 0.1.1 (no_std JSON, MSRV 1.89). No bounded finding model with export-time redaction found.
- audit-records: factlog 0.7.0 (tokio/serde_json/object_store, MSRV 1.89), pamoja-audit 0.2.1 (framework deps, MSRV 1.89), crtx-ledger 0.9.0 (AGPL). No no_std bounded structured log with canonical binary format found.
- scope-policy: ipnet 2.12.3 (`#![no_std]`), cidr 0.3.2 (no_std w/o `std`), reliakit-ratelimit 1.1.0, throttle-machines 0.6.1 — building blocks only; policy layer missing. CIDR math kept in-crate (no dependency).
- Negative search is not proof of absence.

## Dependencies

- audit-records `hash-chain`: `sha2 = "0.10"` (default features off). API verified against local sha2-0.10.9 / digest-0.10.7 source (`Digest::new/update/finalize/digest`). Initially pinned `=0.10.9`; changed to `"0.10"` per coordinator MSRV rule.
- `keyed-chain` NOT offered: hmac 0.12 not in local registry (API unverifiable locally); hmac 0.13 needs digest 0.11 / Rust 1.85+. Documented as future work.
- Optional `serde` (derive) on plain enums only; deliberately not on `Subject`/`Finding`/`Record` to avoid bypassing redaction.
- Dev: proptest 1, serde_json 1 (JSON validity oracle; UNVERIFIED locally). Fuzz: libfuzzer-sys 0.4.

## Static self-review findings (fixed)

1. records/log.rs: tautological assertion in `clear_keeps_sequence` test replaced with an anchor check.
2. records/log.rs: intra-doc link to feature-gated `crate::chain` replaced with plain text (broken link without the feature).
3. records/tests/formats.rs: `mut` pattern in a `proptest!` argument replaced with a plain binding (macro pattern support uncertain).
4. findings/json.rs: misleading test comment fixed.
5. specifications/audit-findings.md: error list was missing `EmptySubject`.
6. Coordinator MSRV rule applied: sha2 requirement, README/notices/spec/design rationale updated.

## Review notes (accepted, documented)

- `as` casts remain only in const fns where bounds are proven (`i < 24`, widening `u8 as u64/u32`), with comments.
- Const-fn array element assignment (`bytes[i] = b`) in `FindingCode::new` relies on stable const_let semantics; flagged for the compile phase.
- `Ipv4Addr::from_str` rejecting leading-zero octets (`192.000.2.0`) is relied upon in a test (Rust ≥ 1.55 behaviour per std docs); verify at compile phase.
- `<[u8]>::utf8_chunks` (1.79) and `split_at_mut_checked` (1.80) are within MSRV 1.81.
- proptest dev-dependency may require a newer host toolchain than 1.81 (coordinator accepted).
- FNV-1a known-answer test ("a" → 0xaf63dc4c8601ec8c) is from the published FNV test vectors; verify at test time.

## Unresolved / assumptions

- No hardware measurements; all RAM figures are estimates.
- `serde_json` and `libfuzzer-sys` licences not inspected at exact versions (UNVERIFIED).
- Budget state persistence across reboots is out of scope (scope-policy).
- SARIF/OCSF mapping documented only (audit-findings).
