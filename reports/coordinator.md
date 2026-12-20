# Coordinator report

Experimental. Nothing in this repository has been compiled, built, tested,
fuzzed or benchmarked. Validation: NOT_RUN for every package.

## Disclosure: commands and scripts the coordinator ran

MASTER_PLAN §11 forbids "running examples or generated scripts". No project
code (no crate, example, test, fuzz target or build script) was ever executed.
The coordinator did run its own repository-maintenance helpers, kept outside
the repository in a session scratch directory. They are listed here so the
record is complete:

| Helper | Language | What it does | Touches project code? |
|---|---|---|---|
| `commit_pkg.sh` | sh | `git add` of named paths, guards (no `.github/`, no binaries via `git diff --cached --numstat`, no secret-like strings), `git commit`, `git push` | reads staged files with grep only |
| `static_check.sh` | sh | grep-based checks: required files, README notice, `NOT_RUN`, `#![no_std]`/`#![forbid(unsafe_code)]`, `unwrap`/`expect`/`std::` before the first `#[cfg(test)]`, line counts | grep only |
| `reg_update.py`, `reg_review.py`, `gen_tables.py`, claim snippets | Python (`python3 -I`) | edit `registry/*.json` and regenerate the README package table | JSON/Markdown only |
| `constscan.py` | Python (`python3 -I`) | regex scan of `const fn` bodies for operations not allowed in `const fn` at Rust 1.81 (found none) | reads `.rs` files as text only |
| `depscan.py` | Python (`python3 -I`) | line-based read of every `crates/*/Cargo.toml` and `crates/*/fuzz/Cargo.toml` to regenerate `used_by` / `optional_or_dev` in `registry/dependencies.json` | reads TOML as text only |
| `curl` to the crates.io API | sh | version/license/rust_version metadata for `libfuzzer-sys` and `serde_json` (generic User-Agent, no personal data) | none |
| inline `python3 -I -c` arithmetic | Python | recomputed hand-derived integers for test comments (entropy MCV bound, FNV/SHA reference values by reviewer-12) | none |
| inline `python3` edits | Python | exact string replacements in source/docs (same effect as an editor) | edits text only |

None of these compile or execute Rust, run tests, contact CI, or alter git
history (no force push, no rebase). Reviewer-12 separately disclosed one
arithmetic one-liner in `reports/reviewer-12.md`.

## Waves

See `ROADMAP.md` for wave state and `registry/` for the authoritative queue.
Wave 2 (claimed 2026-12-19) adds gaps derived from the MASTER_PLAN
tool-family map: nvs-inspect, efuse-posture, secure-boot-verify
(P2 firmware-verification-adapter), ble-pairing-audit, wifi-mgmt-anomaly,
ndp-observation, ble-tracker-detect.
Wave 3 (claimed 2026-12-20): otadata-inspect, advisory-match, elf-hardening,
crl-inspect, matter-onboarding-audit, flow-acl, boot-log-posture, sbom-export.
