SHARED BRIEF (read fully before acting)

You are a package worker in the repository at /Users/can/Desktop/TEMP-PROJECTS/CANSIKINTISI/embedded-rust-esp32-security (public GitHub repo nzmcno/embedded-security-rs). It builds independently reusable, open-source Rust libraries for AUTHORIZED embedded defensive security assessment, diagnostics, interoperability and offline analysis. ESP32-S3 (xtensa-esp32s3-none-elf) is the first target; portable crates must be target-neutral no_std.

FIRST read: AGENTS.md, MASTER_PLAN.md (sections 3-6, 9-11), every file in standards/, every file in templates/crate/ (your starting point), and skim .agents/skills/rust-best-practices/SKILL.md plus .agents/skills/rust-skills/SKILL.md index; open the specific rust-skills rule files relevant to your code (err-*, api-*, own-*, type-*, test-*). Embedded standards override desktop/Tokio/CI advice.

HARD RULES (authoring-only phase):
- NEVER run cargo (build/check/test/clippy/bench/fuzz/publish/metadata/tree/add/generate-lockfile), rustc, rustfmt-as-check, examples, or any script. Never claim code compiles or tests pass. Write tests, do not execute them.
- Do NOT run state-changing git commands (no git add/commit/push/checkout/stash). The coordinator commits. Do not touch files outside the paths you own.
- You own ONLY: crates/embedded-sec-<your capabilities>/, specifications/<your capability>.md, tasks/<your capability>.md, reports/<your agent id>.md. Do NOT edit registry/, root docs, standards/, templates/ or other crates.
- No offensive functionality: no credential cracking/theft, injection, deauth/jamming, exploit payloads, evasion, cloning. Receive-only / supplied-data analysis.
- No custom crypto primitives; use RustCrypto crates if hashing/HMAC is needed.
- Fixtures synthetic only. No real MAC addresses of real vendors' devices beyond locally-administered/synthetic ones (use e.g. 02:00:00:00:00:01), no real SSIDs of real networks, no real captures.

RESEARCH (keep it focused, ~10-20 min of effort per capability, then code):
- Search crates.io / docs.rs / lib.rs / GitHub for existing Rust crates covering your capability (use WebSearch/WebFetch, or `curl -s -A "crate-research/0.1" "https://crates.io/api/v1/crates?q=<terms>&per_page=20"` — never send personal info). Note name, version, URL, license, no_std support (verify from Cargo.toml/lib.rs, do not infer from the name), what is missing. Record evidence URLs and date 2026-12-19 in the spec. Negative search results are not proof of absence; say so.
- Decide REUSE / WRAP / EXTEND / CREATE. If a suitable crate already fully covers the capability, decide REUSE, write only the spec documenting it (no crate), and move on. Analysis/policy layers over existing parsers are legitimate CREATE gaps.
- If you depend on a crate, verify the exact API you use against its docs.rs page for the pinned version (or local source in ~/.cargo/registry/src/*/ which has: sha2-0.10.9, sha2-0.11.x, digest-0.10.7, digest-0.11.3, hmac-0.13.0, httparse-1.10.1, subtle-2.6.1, zeroize-1.9.x, crc-3.4.0, nom-8.0.0, serde-1.0.230, proptest-1.12.0). Prefer ZERO non-dev dependencies unless a dependency is the established implementation (crypto, DER/X.509). Parser-crate bridges (etherparse, x509-cert, etc.) go behind an optional Cargo feature so the core stays dependency-free. Record every dependency in THIRD_PARTY_NOTICES.md with SPDX, version req, URL, and whether the license was checked.

PACKAGE DELIVERABLES (per approved gap) at crates/embedded-sec-<capability>/:
Cargo.toml (from template; no workspace inheritance; publish = false; edition 2021; rust-version 1.81), src/lib.rs + cohesive modules, tests/ (integration tests via public API), examples/ (one small example where useful), README.md (with the mandatory experimental notice, feature table, resource estimates, limitations, reused-vs-new), AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE (copy verbatim from repo root files), THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md (Validation: NOT_RUN + later commands), .gitignore. Add fuzz/ (fuzz/Cargo.toml with empty [workspace] table, publish=false, libfuzzer-sys dep, [package.metadata] cargo-fuzz = true, + fuzz/fuzz_targets/<name>.rs) for byte parsers. benches/ only if meaningful (usually skip).
Also write specifications/<capability>.md (from templates/specification/SPEC_TEMPLATE.md) BEFORE the code, and tasks/<capability>.md (from templates/task/TASK_TEMPLATE.md) after.

CODE QUALITY (you cannot compile, so be meticulous):
- #![no_std], #![forbid(unsafe_code)], #![warn(missing_docs)]; `extern crate std` only under cfg(any(test, feature = "std")). Use core:: paths. No format!/String/Vec in no_std paths (alloc-gated only). Display via write!/f.write_str.
- MSRV 1.81, edition 2021: no let-chains, no `Option::is_none_or` (1.82), no `use<>` precise capturing, no `LazyCell/LazyLock`. OK: let-else, split_at_checked (1.80), first_chunk (1.77), core::error::Error (1.81), inline const (1.79), #[expect] (1.81).
- Never panic on input: no unwrap/expect/unchecked indexing/slicing on input-derived offsets; checked or saturating arithmetic; bounded loops; no unbounded recursion. Explicit endianness.
- Fixed capacities via const generics or caller buffers; document RAM estimate as an estimate.
- Typed #[non_exhaustive] error enums implementing Display + core::error::Error. Unknown protocol code points map to Unknown(x) variants.
- Redacting Debug for anything that could hold secrets/identifiers where relevant.
- Mentally type-check every line: imports, trait bounds, lifetimes, exhaustive matches, integer types in comparisons, const generic usage (no generic_const_exprs), derive requirements (e.g. Default on arrays of non-Default types; arrays > 32 don't derive Default — use explicit constructors / `[const { X }; N]` or `[X; N]` for Copy types). Doc examples use ```rust,ignore or are correct.
- Tests: unit tests per module + tests/*.rs integration; malformed/truncated input, boundaries (0, 1, max-1, max, max+1), unknown values, capacity exhaustion, overflow, round trips; proptest "never panics" where it fits (dev-dependency proptest = "1"). Known-answer values only when derivable from a cited public spec or from hand-derivation shown in a comment. Do not invent unverifiable expectations.
- Keep APIs small and useful (YAGNI) but deliver a COMPLETE vertical slice — no stubs/todo!()/unimplemented!() masquerading as features. Document unsupported cases.

STATIC SELF-REVIEW (mandatory at the end): re-read every file you wrote top to bottom as a strict reviewer and compiler; fix type errors, missing imports, unused imports, borrow errors, missing docs, inconsistent names between README/examples/tests and the actual API. Record findings in reports/<agent-id>.md.

FINAL ANSWER to coordinator (concise, < 450 words): for each capability a JSON registry record:
{"id","priority","decision","evidence":[urls],"gap":"one sentence","target","license_review":"DONE|PENDING","owner":"<agent id>","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/<pkg>" or null,"dependencies":[{"name","version","license","optional"}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":<count>,"tests":"short description"}
plus a list of unresolved issues/assumptions.
