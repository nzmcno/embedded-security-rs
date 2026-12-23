# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, both license texts included (recorded in `tasks/AGENT_BRIEF.md`) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13; the archive has no NCSA text (recorded in `standards/licensing.md`) |

No runtime dependencies.

Documentation only, facts paraphrased, no text copied: Linux kernel documentation 7.4.0, manual pages and NEWS of procps-ng, manual pages of systemd, BusyBox command help, `core(5)`, ArchWiki, RFC 1812, RFC 2827, RFC 3704. The source code of the kernel, procps, BusyBox, systemd, kernel-hardening-checker and `hardhat` was not read.

All files in tests, documentation and the example are synthetic. One test follows the structure of an example in `sysctl.d(5)` with other names and values.
