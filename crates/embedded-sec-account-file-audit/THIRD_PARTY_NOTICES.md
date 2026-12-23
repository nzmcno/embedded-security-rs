# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Source code read for behaviour, not copied:

| Project | Version | License | License checked |
|---|---|---|---|
| https://musl.libc.org | 1.2.6 | MIT | 2026-12-23, `COPYRIGHT` read |
| https://github.com/mkj/dropbear | tag `DROPBEAR_2025.88` | MIT style | 2026-12-23, `LICENSE` read |
| https://github.com/openssh/openssh-portable | tag `V_10_6_P2` | BSD style | 2026-12-23, summary at the start of `LICENCE` read |

Documentation only, paraphrased: libxcrypt 4.5.2 `crypt(5)`, the manuals of man-pages, shadow-utils and Linux-PAM, OWASP Password Storage Cheat Sheet, NIST SP 800-63B-4, ETSI EN 303 645, Debian, Docker and LXD documentation. The source code of glibc, BusyBox, shadow-utils and libxcrypt was not read.

No hash, name or file from a real system is included. Hashes in tests, documentation and the example are one repeated character.
