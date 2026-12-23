REVIEWER BRIEF (independent static review, wave 6 of MASTER_PLAN.md §12)

Repository: a checkout of nzmcno/embedded-security-rs (all paths are relative to the repository root). Read AGENTS.md, standards/*.md (especially api.md, embedded.md incl. "Dependency MSRV pins", testing.md) first.

You review crates written by OTHER agents. Nothing has ever been compiled; your job is to be the compiler and a strict reviewer.

HARD RULES: never run cargo, rustc, rustfmt, tests, examples or scripts. Never run state-changing git commands (no add/commit/push/checkout/stash/reset). Edit ONLY files inside the crates assigned to you and write reports/<your reviewer id>.md. Do not touch registry/, root docs, or other crates.

For each assigned crate, read EVERY file in src/, tests/, examples/, fuzz/, plus Cargo.toml, README.md, docs/. Check, in this order:
1. Compile errors: missing/unused imports, wrong paths, type mismatches (integer widths, usize vs u32, i8 vs i16), borrow/lifetime errors (including E0716: `let x = parse(&make_bytes(..)).unwrap();` where `x` borrows the temporary and is used in a later statement; bind the bytes first), moved values, non-exhaustive matches, trait bounds missing (Copy/Clone/Debug/PartialEq derives needed by tests or by #[derive] on containing types), const generic misuse (no arithmetic on const params in types), arrays [T; N] needing Copy or const initializers, Default derive on arrays > 32, `?` on wrong error types, method names that do not exist on core types at MSRV 1.81 (e.g. is_none_or, let-chains), private items used in tests/ (integration tests only see pub API), doc-test code blocks that are not `ignore` but would fail, features referenced in cfg but not declared in Cargo.toml, dev-dependencies used in lib code, `std::` used in no_std lib code outside cfg(test)/feature std.
2. Panics on input: indexing/slicing with input-derived offsets, unchecked arithmetic that can overflow in debug builds, unwrap/expect in library paths, unbounded loops/recursion.
3. API/standards: #[non_exhaustive] errors with Display + core::error::Error, Unknown variants, redacting Debug for sensitive data, README/examples/docs consistent with real API names, README experimental notice, docs/validation.md says NOT_RUN, THIRD_PARTY_NOTICES lists every dependency, dependency versions respect the MSRV pins.
4. Test intent: expected values derivable (check hand derivations, recompute a few by hand), tests actually assert what their names claim, integration tests use only public API.

FIX every definite error you find directly in the files (minimal, careful edits; keep style). For uncertain issues (e.g. unsure of an upstream crate API), do not guess — document them. Append a "Static review (independent)" section to the crate's docs/validation.md listing reviewer id, today's date, what was checked, fixes made, open issues. Write reports/<reviewer id>.md with per-crate findings (file:line, issue, fix or open).

FINAL ANSWER (< 300 words): per crate: number of definite errors fixed (with 1-line examples), open issues, and your confidence that it would compile (low/medium/high) — clearly labelled as an estimate, not a compilation result.
