# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source and documentation read, not copied:

| Project | Version | License | What was read |
|---|---|---|---|
| sudo, https://github.com/sudo-project/sudo | `sudoers(5)` of 1.8.20, 1.8.26, 1.8.28, 1.8.31p2, 1.9.0, 1.9.3, 1.9.5p2, 1.9.8, 1.9.10, 1.9.13p3, 1.9.14, 1.9.15p5, 1.9.16p2, 1.9.17p2 and of the branch `main` | ISC-style | the manual pages, in parts |
| sudo | branch `main` on 2026-12-23; the commit was not recorded | ISC-style | `NEWS`; `toke.l`, `gram.y`, `toke_util.c`, `match.c`, `match_command.c`, `alias.c`, `lookup.c`, `defaults.c`, `def_data.in`, `env.c`, in parts |
| sudo advisories, https://www.sudo.ws/security/advisories/ | 2026-12-23 | not stated on the pages read | affected versions of seven vulnerabilities |
| sudo | 1.9.17p2, and `NEWS` and `def_data.in` of the branch `main` on 2026-12-23, read by the reviewer | ISC-style | `sudoers(5)`, `toke.l`, `gram.y`, `toke_util.c`, `match.c`, `match_command.c`, `alias.c`, `lookup.c`, `defaults.c`, `env.c`, in parts |
| sudo-rs, https://crates.io/crates/sudo-rs | 0.2.16 | Apache-2.0 OR MIT, by its `Cargo.toml` | `README.md`, `docs/man/sudoers.5.md`, `src/sudoers/`, `src/defaults/`, in parts |
| OpenDoas, https://github.com/Duncaen/OpenDoas | 6.8.2 | ISC | `parse.y`, `doas.c`, `env.c`, `doas.conf.5`, `doas.1` |
| OpenBSD | `master` on 2026-12-23 | ISC | `doas.conf.5`, `doas.1` |

Names of options and tags, the form of their values, the grammar and the effect of options are taken from there as facts. The implementation is new and written in its own words. No code and no text was copied, so no licence text of these projects is included.

The table of programs and the lists of variables come from general knowledge of what they are for. No collection of misuse techniques was used.

The other crates that were looked at are named in `../../specifications/sudoers-audit.md`.

**Not read:** copyleft sources.
