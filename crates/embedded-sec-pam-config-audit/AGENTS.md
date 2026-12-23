# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. No recursion. Bounded resources, and a finding when a bound is reached.
- Findings carry codes, numbers and module names from `src/modules.rs`, never text from the input. `Word`, `Words`, `Rule` and `Rules` get no `Debug`.
- The two worst errors: a stack that lets everybody in without a finding, and a check that is believed but can be skipped. Any change in `src/judge.rs` has to keep the argument in `docs/design.md` true. Update both together.
- A module gets the role `Check` only if its documentation says that it refuses without a proof. If in doubt, it stays unknown.
- `Flow` may contain more than the truth, `wins` never. Do not mix them up.
- Linux-PAM and OpenPAM are under BSD-style licences. Their source may be read; write the rules in your own words and record what you opened. Do not open files that are under the GPL only.
- Keep the severities in line with `embedded-sec-account-file-audit`, `embedded-sec-sshd-config-audit` and `embedded-sec-lighttpd-config-audit`.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
