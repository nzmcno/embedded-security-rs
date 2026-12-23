# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, manifest and both license texts |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, manifest and license files; the archive has no NCSA text |

No runtime dependencies.

Read for facts, not copied:

| Source | License |
|---|---|
| Linux: Kconfig files (v3.6 to v7.4), `scripts/kconfig/confdata.c`, `scripts/kconfig/symbol.c`, `lib/cmdline.c`, `security/lockdown/lockdown.c`, `Documentation/admin-guide` | GPL-2.0 |
| Kernel Self Protection Project, Recommended Settings, https://kspp.github.io/Recommended_Settings | GPL-2.0 (`LICENSE` of its repository) |
| kernel_lockdown(7), https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html | see man-pages |
| https://crates.io/crates/kcheck 0.2.1, `src/kconfig.rs` | MPL-2.0 |

From this repository (MIT OR Apache-2.0): the table of kernel arguments in `src/arguments.rs` follows `embedded-sec-uboot-env-audit`.

Not opened: kernel-hardening-checker (GPL-3.0) and its rule files. Of `hardhat` 0.1.0 (GPL-3.0-only) only the README and the manifest were read.

All configurations in tests, documentation and the example are synthetic.
