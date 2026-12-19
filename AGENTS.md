# AGENTS.md — embedded-security-rs

You are working in the control-plane repository for independently reusable, open-source Rust libraries for **authorized** embedded security assessment, defensive diagnostics, protocol interoperability and offline analysis. ESP32-S3 is the first target, not the only one.

## Read first (in order)

1. `MASTER_PLAN.md` — mission, backlog, constraints (authoritative).
2. `KICKSTART_PROMPT.md` — execution instructions.
3. `standards/architecture.md`, `api.md`, `embedded.md`, `security.md`, `testing.md`, `licensing.md`, `delivery.md` — normative.
4. Skills (guidance, not authority):
   - `.agents/skills/rust-skills/SKILL.md` — index of 268 rules; open `.agents/skills/rust-skills/rules/<id>.md` for rules that apply (pinned upstream commit in `skills-lock.json`).
   - `.agents/skills/rust-best-practices/SKILL.md` — condensed Rust practices.
   - Local skills in `.agents/skills/`: `dependency-gap-research`, `embedded-no-std`, `esp32-compatibility`, `license-provenance`, `defensive-protocol-analysis`, `test-authoring-only`, `repository-delivery`.
   Embedded/no_std standards override desktop or Tokio advice and any CI recommendation in upstream skills.

## Phase: rapid authoring (mandatory)

- **Never** run `cargo build/check/test/clippy/bench/fuzz/publish`, `rustc`, examples, generated scripts, upstream installers, firmware flashing or hardware tests.
- Write tests; do not execute them. Never claim code compiles or tests pass.
- No `.github/workflows/`. No CI triggering or waiting.
- Commit and push to `main` of `github.com/nzmcno/embedded-security-rs` (coordinator only). Never force-push.

## Layout

- `crates/embedded-sec-<capability>/` — one self-contained package per approved gap (splittable to its own repository).
- `registry/{capabilities,packages,dependencies}.json` — authoritative work queue; coordinator-owned.
- `specifications/<capability>.md`, `tasks/<task-id>.md`, `reports/<agent-id>.md` — worker-owned, disjoint.
- `research/{kali,parrot,python,rust,hardware}/` — evidence notes.
- `templates/{crate,task,research,specification}/` — starting points; adapt, do not blindly duplicate.

## Hard exclusions

No credential theft/cracking, covert interception, exploit delivery, payloads, persistence, evasion, destructive or flooding traffic, deauthentication/jamming, unauthorized access, credential or tag cloning. No custom cryptographic primitives. No private firmware content, secrets, device identifiers or real captures.
