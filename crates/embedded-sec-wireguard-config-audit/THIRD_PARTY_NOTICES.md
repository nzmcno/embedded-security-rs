# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source code and documentation read, not copied. The files are listed in `../../specifications/wireguard-config-audit.md`. Published example keys are quoted as facts, with their source, in `src/key.rs`.

| Project | Version | License | License checked |
|---|---|---|---|
| WireGuard for Windows | commit 6ece77bc487c8aa697e3c092197621c4f3e5ccb8 | MIT | 2026-12-23, `COPYING` read |
| WireGuard for iOS and macOS | commit 2fec12a6e1f6e3460b6ee483aa00ad29cddadab1 | MIT | 2026-12-23, `COPYING` read |
| WireGuard for Android | commit e7b3a3c118836e112620b1302a8ba1873ad4daac | Apache-2.0 | 2026-12-23, `COPYING` read |
| wireguard-go | commit b3bc704ef0ee21a36298601a9e1e5ff90377ac52 | MIT | 2026-12-23, `LICENSE` read |
| https://github.com/trombik/esp_wireguard | commit 9217c5b | BSD-3-Clause | 2026-12-23, `LICENSE` read; only example keys quoted |
| https://github.com/smartalock/wireguard-lwip | commit cfba916 | BSD-3-Clause | 2026-12-23, `LICENSE` read; only example keys quoted |
| https://docs.rs/wireguard-conf/2.0.0 | 2.0.0 | MIT or Apache-2.0 | crates.io metadata only; one example key quoted |
| https://docs.rs/defguard_wireguard_rs/0.12.7 | 0.12.7 | Apache-2.0 | crates.io metadata only; one example key quoted |

The manual pages wg(8) and wg-quick(8), the pages of wireguard.com and the WireGuard paper were read for behaviour. Only short quotations and example keys are taken from them.

**Not read:** the source of wireguard-tools and of the Linux kernel module (GPL-2.0), and the crates `qanah`, `wireguard-control`, `wireguard-keys` and `easywireguard` (GPL, LGPL, AGPL).
