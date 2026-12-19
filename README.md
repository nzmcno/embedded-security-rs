# embedded-security-rs

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Independently reusable, open-source Rust libraries for **authorized** embedded security assessment, defensive diagnostics, protocol interoperability and offline analysis. ESP32-S3 (`xtensa-esp32s3-none-elf`) is the first target, not the only one: most packages are portable `#![no_std]`, allocation-free and target-neutral.

This repository is also the control plane (roadmap, standards, registry, specifications) described in [MASTER_PLAN.md](MASTER_PLAN.md).

## Repository model

The authorized namespace for this work is this single repository. The master plan's "one repository per package" model is realised as one **self-contained** package directory per approved gap under [`crates/`](crates/). Each package has its own `Cargo.toml` (no workspace inheritance), licenses, notices, docs and tests, and depends on no other package here unless documented, so it can be split into its own repository unchanged.

## Packages

See [`registry/packages.json`](registry/packages.json) (authoritative) and [ROADMAP.md](ROADMAP.md). Every package is version `0.1.0`, `publish = false`, status `PUSHED_UNVERIFIED`, validation `NOT_RUN`.

## Layout

| Path | Purpose |
|---|---|
| `crates/embedded-sec-*/` | Packages (one per capability gap) |
| `standards/` | Architecture, API, embedded, security, testing, licensing, delivery standards |
| `specifications/` | Per-capability specifications written before code |
| `registry/` | Capability queue, packages, reused dependencies (JSON) |
| `research/` | Evidence notes (Rust crates, tool families, hardware) |
| `templates/` | Crate, specification, task and research templates |
| `tasks/`, `reports/` | Per-task records and per-agent reports |
| `.agents/skills/` | Reviewed upstream Rust skills (pinned in `skills-lock.json`) and local skills |

## Scope and exclusions

In scope: receive-only observation, parsing and validation of supplied data, policy evaluation, inventory, evidence handling and reporting. Out of scope and never implemented: credential theft or cracking, covert interception, exploit delivery, payloads, persistence, evasion, destructive or flooding traffic, deauthentication or jamming, unauthorized access, credential or tag cloning, custom cryptographic primitives.

## Status of claims

- Nothing has been compiled (`cargo build/check/test` were deliberately not run in this phase).
- No tests have been executed; no coverage or timing figures exist.
- No hardware has been used. Board, flash, PSRAM and pinout are unknown.
- No crates.io releases. Dependency research is preliminary; see each package's `THIRD_PARTY_NOTICES.md`.

## License

Independently authored code is licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. Third-party material is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). This licensing policy is a proposal, not legal clearance.
