# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources: every new walk over the text goes through `Audit::walk`, which pays for it.
- Findings carry kinds, numbers and counts, never text from the input. `Text` has no `Debug` on purpose.
- An option, value, type or line that is not understood must give a finding.
- A protection that depends on the reader counts only if the caller names the reader.
- Rules need a source in a manual page or in kernel documentation. util-linux, BusyBox and Linux are GPL, systemd is LGPL: never copy or translate their text, tables or code.
- Do not write that `noexec` stops scripts, that `ro` stops root, or that something is not mounted because it is not in the text.
- Advice in the README must not cost an owner a device that starts.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
