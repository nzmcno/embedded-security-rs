# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source code read, not copied. The files are listed in `../../specifications/openwrt-config-audit.md`.

| Project | Version | License | License checked |
|---|---|---|---|
| firewall4 | commit 59a9db83258a532563e12eb61baac54f839d6634 | ISC | 2026-12-23: `PKG_LICENSE` in the package `Makefile` of openwrt/openwrt. The repository itself has no licence file |
| uhttpd | commit 93b05e0b65d91c23c5aa8fdde378df1f174ec71d | ISC | 2026-12-23: header of each file read |
| rpcd | commit 469d7852316ef692805396d8af744ec43604b842 | ISC | 2026-12-23: header of `session.c` |
| LuCI | commit b014e845e02764842b309435002adaea60263940 | Apache-2.0 | 2026-12-23: `LICENSE` read |
| ucode | branch `master` on 2026-12-23, commit not recorded | ISC | 2026-12-23: `LICENSE` read. Read by the reviewer |
| `uci_rs` | 0.1.2 | MIT | 2026-12-23: crates.io metadata |

Documentation of openwrt.org was used through summaries in search results only.

**Not read:** libuci (LGPL-2.1), netifd and the package files of openwrt/openwrt (GPL-2.0), the crates `ucifer` (GPL-3.0-or-later) and `uci2` (MPL-2.0).
