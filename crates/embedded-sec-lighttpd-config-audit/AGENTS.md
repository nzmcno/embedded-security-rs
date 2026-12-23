# Agent instructions for this package

- Read `../../AGENTS.md` and `../../standards/` first. Apply `.agents/skills/rust-skills/` and `.agents/skills/rust-best-practices/` selectively; embedded standards win.
- Authoring-only phase: never run cargo, rustc, tests, examples or scripts. Never claim compilation or test success.
- Keep `#![no_std]` and `#![forbid(unsafe_code)]`. No panics on input. No recursion. Bounded resources, and a finding when a bound is reached.
- Findings carry codes, numbers and option names from `src/options.rs`, never text from the input. `Str`, `Value`, `Lexer`, `Context` and `Setting` get no `Debug`.
- What the crate cannot follow (variable, condition, included text, version) must give a finding, never silence.
- `Config::is_loaded` is for protections, `Config::may_be_loaded` for dangers. Do not mix them up.
- A guard counts only if it surely covers the whole service (`Guard` in `src/access.rs`). If in doubt, it does not.
- lighttpd is under the BSD-3-Clause licence. Its source may be read; write the rules in your own words and record what you opened.
- Keep the severities in line with `embedded-sec-http-policy`, `embedded-sec-tls-policy` and `embedded-sec-openwrt-config-audit`.
- Update `CHANGELOG.md`, the finding tables in `README.md` and `THIRD_PARTY_NOTICES.md` with every change.
