# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. Bounded resources, no recursion.
- **The OCPP documents are under CC BY-ND 4.0.** Names, numbers and facts only; copy no text, table or example. Do not open copyleft code, such as SteVe (GPL-3.0). Check the licence of any other implementation first.
- No code that connects to a station or a central system or builds a message, and no explanation of how to charge at the cost of others.
- Findings carry codes, numbers and names of settings of the standard, never a name or value from the input. The same holds for every `Debug`.
- What is missing or cannot be read never counts as good. A second entry never hides a weak first one.
- A new setting needs: a line in `src/item.rs`, a judgement in `src/rules.rs` or a line under "Limitations", and tests. A name without a judgement belongs into `src/name.rs`, with its source in `THIRD_PARTY_NOTICES.md`.
- Do not rate the usual choice of operators, known customers who charge while offline, as a danger.
- Advice in the README must keep the station reachable, and say what a change can break.
- Update `CHANGELOG.md`, the finding tables in `README.md`, `docs/validation.md` and `THIRD_PARTY_NOTICES.md` with every change.
