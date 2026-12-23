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

All files in tests, documentation and the example are synthetic. Addresses are from the documentation range 192.0.2.0/24 or loopback.
