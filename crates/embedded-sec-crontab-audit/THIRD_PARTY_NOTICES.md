# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source code read for facts on 2026-12-23, not copied:

| Project | Version | License | What was read |
|---|---|---|---|
| cron of Debian (Vixie cron) | 3.0pl1-197 | Paul Vixie's license, permissive | `entry.c`, `env.c`, `user.c`, `do_command.c`, in parts, with the patches of Debian to them |
| cronie, https://github.com/cronie-crond/cronie | commit `e082df2a1bf06baae8100fc641da14a4403b4a40` | ISC and Paul Vixie's license for the parts read | `entry.c`, `env.c`, `misc.c`, `database.c`, `user.c`, `macros.h`, `do_command.c`, in parts |
| unbidden, https://crates.io/crates/unbidden | 0.3.4 | MIT | comments about BusyBox crond in `src/collect/cron.rs` |

Documentation read, facts written in our own words:

| Document | Source |
|---|---|
| crontab(5), crontab(1), cron(8), run-parts(8), anacrontab(5) of Debian 13 | https://manpages.debian.org/trixie/ |
| crontab(5), crontab(1), cron(8), anacrontab(5), anacron(8) of cronie | https://man7.org/linux/man-pages/man5/crontab.5.html and others there |
| crontab(1), crond(8) of dcron, only the text of the manuals | manuals in the project and in distributions |
| crontab(5) of FreeBSD | https://man.freebsd.org/cgi/man.cgi?crontab(5) |
| Help texts of BusyBox | https://www.busybox.net/downloads/BusyBox.html |
| crontab of POSIX | https://pubs.opengroup.org/onlinepubs/9799919799/utilities/crontab.html |

Names of settings, times and options, the form of lines and what the programs do with them are taken from there as facts. No code, sentence, table or example was copied, so no license text of these projects is included.

The tables of programs and their options come from general knowledge of what they are for. No collection of misuse techniques was used. All texts in tests and examples are synthetic.

The other crates that were looked at are named in `../../specifications/crontab-audit.md`.

Buildroot is under GPL-2.0-or-later. Its short start script for crond, `package/busybox/S50crond`, was opened to see how crond is started there. Nothing was taken from it.

**Not opened:** the source of BusyBox, dcron, fcron and of anacron in cronie, and `database.c` of the cron of Debian, which are under the GPL, at least in part; crates under GPL, LGPL and AGPL.
