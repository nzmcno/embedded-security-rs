# Delivery standard

## Phase rules

- Allowed: reading public docs/source, writing source/tests/docs, static review, Git operations, commit and push to `main` of the authorized repository.
- Forbidden: cargo build/check/test/clippy/bench/fuzz/publish, rustc, running examples or scripts, flashing, hardware tests, executing upstream installers, creating or triggering CI, waiting for CI or PR approvals, force-push.
- No `.github/workflows/` files are created in this phase.

## Status vocabulary (registry)

Decision: RESEARCH, REUSE, WRAP, EXTEND, CREATE, PORT, HOST_ONLY, HARDWARE_REQUIRED, BLOCKED_LICENSE, BLOCKED_TECHNICAL.
Status: QUEUED, CLAIMED, SPECIFIED, AUTHORED, STATIC_REVIEWED, PUSHED_UNVERIFIED, BLOCKED.
Validation: NOT_RUN (always, in this phase).

## Package checklist (per `crates/<package>/`)

Cargo.toml, src/lib.rs + cohesive modules, tests/, examples/ (where useful), README.md (with the mandatory notice), AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/design.md, docs/validation.md, .gitignore. fuzz/ and benches/ only when meaningful.

Specification first: `specifications/<capability>.md` from `templates/specification/`.

## Mandatory README notice

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

## Ownership

The coordinator owns `registry/*.json`, root docs and commits. Package workers own their `crates/<package>/`, `specifications/<capability>.md`, `tasks/<task-id>.md` and `reports/<agent-id>.md` only.
