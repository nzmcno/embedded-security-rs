# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input, no recursion, no allocation.
- Never write or imply that a boot chain is secure. A required key is a condition, not a proof.
- `Purpose` stays an explicit input without a default. Findings about keys and `/config` only for control trees.
- Look nodes and properties up through `Auditor::find_node`, `value`, `text` and `number`: first match as in libfdt, and a finding for a second one.
- Pay with `Auditor::pay` or `pay_units` before a walk. A refusal is `DTA-009`, never silence.
- Never print kernel arguments, boot commands or property values. `Finding::subject` comes from tables of this crate.
- Finding codes `DTA-001`..`DTA-055` are stable: add new ones at the end of the table in `src/finding.rs`, never reuse or renumber. Update README and specification with them.
- Severities and the table in `src/kernel.rs` agree with `embedded-sec-uboot-env-audit` (`docs/design.md` lists the differences and why they exist), the scale for SysRq and the settings of `sysctl.*=` with `embedded-sec-sysctl-config-audit`, those of the keys with `embedded-sec-fit-image-inspect`. Report a difference to the coordinator instead of editing the other package.
- U-Boot and Linux are GPL: take facts, no code, comments or text. Record what you read in `THIRD_PARTY_NOTICES.md`.
- Update `CHANGELOG.md`, `docs/design.md` and `THIRD_PARTY_NOTICES.md` with every change.
