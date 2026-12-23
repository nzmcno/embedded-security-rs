# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded by `embedded-sec-init-service-audit` |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded by `embedded-sec-init-service-audit` |

No runtime dependencies.

Code from this repository: `src/command.rs`, `src/program.rs`, most of `src/exec.rs` and parts of `src/finding.rs` come from `embedded-sec-init-service-audit` (MIT OR Apache-2.0, same repository) and were changed. See `docs/design.md`.

Source code read for the comparison, not copied:

| Project | Version | License (crates.io) |
|---|---|---|
| https://crates.io/crates/systemd-lsp, `src/diagnostics.rs` | 2026.12.3 | MIT |
| https://crates.io/crates/systemd-linter | 0.1.3 | MPL-2.0 |
| https://crates.io/crates/pledgeshield, `src/harden/systemd.rs` | 0.0.2 | MIT |

Documentation only, paraphrased: manual pages and `docs/ENVIRONMENT.md` of systemd 263 (LGPL-2.1-or-later), systemd.service(5) of version 251, agetty(8) and login(1) of util-linux. Four unit files of systemd were read to compare the expected findings; none was copied. The source code of systemd was not read.

All files in tests, documentation and the example are synthetic. Addresses are from the documentation ranges 192.0.2.0/24 and 2001:db8::/32, loopback, or unspecified.
