# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources.
- Defensive only: the owner's text goes in, findings come out. Do not load or change rules, and do not describe how to get around one.
- What the crate cannot judge stays unknown. A new condition in `src/rule.rs` must either be evaluated exactly in `src/packet.rs` and in `Rule::covers`, or set `unclear`. Never ignore it.
- No address, interface name, chain name, set name or comment in a finding, `Debug`, `Display` or panic message. `Rule`, `Model` and `Interface` have no `Debug` for this reason.
- Do not read the source of iptables, ipset, nftables or the kernel (GPL), and do not copy from it. If the manual pages leave something open, add it to the table of assumptions in the README.
- Changes to the sample addresses or ports in `src/packet.rs` also concern `tests/properties.rs` and the README.
- Advice in the README must not lock the owner out of a remote device.
- Update `CHANGELOG.md`, the finding tables in `README.md` and in the specification, and `THIRD_PARTY_NOTICES.md` with every change.
