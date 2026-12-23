# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded by `embedded-sec-init-service-audit` |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded by `embedded-sec-init-service-audit` |

No runtime dependencies.

Code from this repository: `src/command.rs`, `src/program.rs`, `src/wrapper.rs`, most of `src/exec.rs` and parts of `src/finding.rs` come from `embedded-sec-init-service-audit` (MIT OR Apache-2.0, same repository) and were changed. See `docs/design.md`.

Source code read for the comparison, not copied:

| Project | Version | License (crates.io) |
|---|---|---|
| https://crates.io/crates/systemd-lsp, `src/diagnostics.rs` | 2026.12.3 | MIT |
| https://crates.io/crates/systemd-linter | 0.1.3 | MPL-2.0 |
| https://crates.io/crates/pledgeshield, `src/harden/systemd.rs` | 0.0.2 | MIT |

Documentation only, paraphrased: manual pages and `docs/ENVIRONMENT.md` of systemd 263 (LGPL-2.1-or-later), systemd.service(5) of version 251, agetty(8) and login(1) of util-linux. Four unit files of systemd were read to compare the expected findings; none was copied. The source code of systemd was not read.

Documentation read on 2026-12-23 for the options in `src/wrapper.rs`. The tables hold names and letters of options; rules and messages are in own words. No source code of these projects was read.

| Project | Pages |
|---|---|
| util-linux (2.43.devel on man7.org) | runuser(1), su(1), setpriv(1), unshare(1), nsenter(1), ionice(1), taskset(1), chrt(1), prlimit(1), flock(1), setsid(1), uclampset(1), choom(1), newgrp(1), setarch(8), switch_root(8) |
| sudo | sudo(8) |
| libcap | capsh(1) |
| GNU coreutils 9.12 | env(1), nice(1), nohup(1), stdbuf(1), timeout(1), chroot(1) |
| GNU time | time(1) |
| kbd | openvt(1) |
| iproute2 | ip(8), ip-netns(8), ip-vrf(8) |
| shadow-utils 4.19.0 | sg(1) |
| systemd | systemd-run(1), run0(1) |
| OpenBSD, OpenDoas 6.8.2 | doas(1) |
| su-exec, gosu | README files |
| runit | chpst(8) |
| daemontools | pages of `setuidgid` and `envuidgid` |
| s6 | pages of `s6-setuidgid`, `s6-envuidgid`, `s6-applyuidgid` |
| firejail 0.9.82.2 | list of options |
| BusyBox | command help on busybox.net, busybox(1) of Debian unstable |
| toybox | command help on landley.net |

All files in tests, documentation and the example are synthetic. Addresses are from the documentation ranges 192.0.2.0/24 and 2001:db8::/32, loopback, or unspecified.
