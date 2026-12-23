# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, manifest and both license texts (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, manifest and license files; the archive has no NCSA text |

No runtime dependencies.

Source code read for behaviour, not copied:

| Project | Version | License |
|---|---|---|
| NetBSD `usr.sbin/inetd/parse.c` | revision 1.6 | BSD style |
| OpenBSD `usr.sbin/inetd/inetd.c` | revision 1.165 | BSD style |
| FreeBSD `usr.sbin/inetd/inetd.c` | main branch, 2026-12-23 | BSD style |
| https://crates.io/crates/unbidden | 0.3.4 | MIT, `LICENSE` read |

Documentation only, paraphrased: comments of the BusyBox example `inittab`, BusyBox command help, Buildroot manual, manual pages of sysvinit, util-linux, mingetty, inetutils, netkit and the BSD systems, ETSI EN 303 645. The source code of BusyBox, procd, sysvinit and GNU inetutils was not read. No example file was copied.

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

All files in tests, documentation and the example are synthetic. Addresses are from the documentation range 192.0.2.0/24 or loopback.
