# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source code and documentation read, not copied. The files are listed in `../../specifications/rauc-config-audit.md`.

| Project | Version | License |
|---|---|---|
| RAUC | v1.15.2; `config_file.c` and `manifest.c` of older releases | LGPL-2.1 |
| GLib | 2.86.0, `gkeyfile.c` | LGPL-2.1-or-later |
| OpenSSL | 3.5, `cms_smime.c`, `x509_vpm.c`, `v3_purp.c` | Apache-2.0 |

Names of groups, keys and values are quoted as facts.
