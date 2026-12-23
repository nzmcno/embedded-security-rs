# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Documentation read on 2026-12-23, not copied. The addresses are in `../../specifications/rsyncd-config-audit.md`.

| Project | License | What was read |
|---|---|---|
| rsync | GPL-3.0-or-later | manual page rsyncd.conf(5) of 3.0.0 to 3.5.2, rsync-ssl(1), release notes, `SECURITY.md`, security page, advisories |
| CVE program | terms of use of the CVE program | records of the weaknesses that the release notes name |

Names of settings, documented values, defaults and effects are taken from there as facts, and two example passwords of the manual page as entries of a list of bad passwords. The messages and texts of this crate are its own words.

**Not read:** the source code of rsync.
