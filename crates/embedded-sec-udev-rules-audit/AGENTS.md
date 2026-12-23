# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input, no recursion. Bounded resources, and a finding for each limit.
- Findings carry kinds and numbers, never text from the input or from file names.
- A line that is not understood must give a finding. A doubtful condition may add a finding or make it more serious, never remove it.
- systemd and eudev are LGPL and GPL, BusyBox is GPL: use manuals, release notes and published rules for facts. Do not open their C source, and copy no rules files. Fixtures are synthetic.
- A new release of systemd needs: keys, braces and operators in `src/rule.rs`, substitutions in `src/value.rs`, options in `src/judge.rs`, builtins in `HELPERS` of `src/command.rs`, and the documents that name 262.
- A new entry in the table of `src/device.rs` needs a new value of `SAMPLES`, at most 128 entries, and a name of at most 30 characters.
- The lists in `src/command.rs` and `src/secret.rs` agree with `../embedded-sec-systemd-unit-audit`. Change both.
- Do not write that an empty result means that devices are protected. Do not describe attacks.
- Update `CHANGELOG.md`, the tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
