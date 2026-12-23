# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Read on 2026-12-23 for facts, not copied. The addresses are in `../../specifications/miniupnpd-config-audit.md`.

| Project | License | What was read |
|---|---|---|
| miniupnpd 2.3.14 | BSD-3-Clause, `LICENSE` of the repository and header of each file; `pcpserver.c` has its own text of the same license | `options.c`, `upnppermissions.c`, `miniupnpd.c`, `upnpredirect.c`, `upnpsoap.c`, `upnppinhole.c`, `natpmp.c`, `pcpserver.c`, `getifaddr.c`, `minissdp.c` and others outside the directories for firewalls; `configure`, `miniupnpd.conf`, manual page, README, `Changelog.txt` |
| miniupnpd, 22 tags from 1.8 to 2.3.13 | BSD-3-Clause | `options.c`, `upnppermissions.c`, `miniupnpd.c`, `configure`, `miniupnpd.conf`, searched and compared, not read completely; in the review also `upnpsoap.c`, `pcpserver.c`, `upnppinhole.c`, `upnpredirect.c`, `natpmp.c`, `minissdp.c`, `getifaddr.c` and `upnphttp.c` of 12 of these tags |
| National Vulnerability Database | public domain, a work of the US government | entries for "miniupnpd" |
| Debian security tracker | facts only | page of CVE-2026-5720 |

Names of settings, values, defaults, limits and effects are taken from there as facts. The code, the messages, the order of the table and the examples are this crate's own.

**Not read:** the directories `netfilter/`, `netfilter_nft/`, `pf/`, `ipf/` and `ipfw/` of miniupnpd, where files may have another license; the start script of OpenWrt (GPL-2.0); the documentation of OpenWrt (not reachable without passing a check for robots).
