# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Read for facts, not copied:

- systemd (LGPL-2.1-or-later, parts GPL-2.0): manual pages udev(7), udevadm(8), systemd-udevd.service(8), `NEWS`, titles and descriptions of a few issues and pull requests, the unit file of systemd-udevd, and published rules files for usual groups, modes and keys.
- udev before it joined systemd (GPL-2.0): `NEWS`.
- eudev (GPL-2.0): manual page udev(7).
- BusyBox (GPL-2.0): published command help, for `mdev.conf`.
- Linux (GPL-2.0): documentation of USB authorisation.
- `sootmark-persistence` 0.4.1 (MIT OR Apache-2.0): README and `src/udev.rs`. `Celine1337/udev-rules` (MIT): README, `Cargo.toml`, `src/lib.rs` and the start of `src/lint.rs`. `reforge-lintian-udev` 0.1.0 (GPL-2.0-or-later): README and `Cargo.toml` only. They were read for the comparison in the specification.

No C source of systemd, udev, eudev or BusyBox was opened, and no rules file was copied. The names of keys, options, substitutions, devices, subsystems, groups and properties are quoted as facts. All rules in tests and examples were written for this package.
