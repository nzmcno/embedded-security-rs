# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source and documentation read, not copied:

| Project | Version | License | What was read |
|---|---|---|---|
| Linux-PAM | tag `v1.7.4`, commit `a9eba8dc365abcf52e747240a67c280cf7050bfd` | by its file `COPYING`: a licence in the style of BSD-3-Clause, or the GPL, by choice. Files with a header of their own offer the same choice, as far as they were read | `COPYING` (part), `NEWS`, `ChangeLog.old` (single lines), `conf/pam.conf`; in `libpam`: `pam_dispatch.c`, `pam_handlers.c`, `pam_misc.c`, `pam_tokens.h`, lines of `pam_private.h` and `pam_start.c`; in `libpam_internal`: `pam_line.c`, `pam_line.h`; lines of `meson.build` and `meson_options.txt`; `doc/man/pam.conf-syntax.xml`, `pam.conf-dir.xml` |
| Linux-PAM, modules | the same tag | the same | whole or in parts: `pam_faillock.c`, `faillock_config.c`, `support.c`, `support.h` and `pam_unix_auth.c` of `pam_unix`, `pam_wheel.c`, `pam_localuser.c`, `pam_nologin.c`, `pam_exec.c`, `pam_listfile.c`; single lines of `pam_env.c`, `pam_usertype.c`, `pam_userdb.c`, `pam_securetty.c`, `pam_shells.c`, `pam_filter.c`, `pam_stress.c`, `pam_echo.c` and other modules; the manual pages of the modules |
| Linux-PAM | single files of 1.1.8, 1.2.0, 1.3.1, 1.4.0, 1.5.3, 1.6.1 and 1.7.2 | as above, not checked again for each release | `pam_handlers.c`, `pam_dispatch.c`, `pam_misc.c`, `pam_nologin.c`, `support.h`, `modules/Makefile.am`, manual pages of `pam_tally`, `pam_tally2`, `pam_unix`, `pam_cracklib`, `pam_env`; for changes between releases |
| Debian package `pam` | https://salsa.debian.org/vorlon/pam, `debian/patches` | patches to Linux-PAM; no licence stated in the patches read | `031_pam_include`, `nullok_secure-compat.patch`, `045_pam_dispatch_jump_is_ignore`, `0024-Warn-when-usr-lib-pam.d-is-used.patch`, start of `lib_security_multiarch_compat` |
| OpenPAM | copy in `contrib/openpam` of freebsd-src | BSD-3-Clause | `openpam_dispatch.c`, `openpam_configure.c`, `pam.conf.5`, `HISTORY` (part) |
| google-authenticator-libpam | 2026-12-23 | Apache-2.0 | readme, manual page |
| pam-u2f | 2026-12-23 | BSD-2-Clause style | readme, `NEWS` |
| yubico-pam | 2026-12-23 | BSD-2-Clause style | readme |
| manual pages on man.archlinux.org | 2026-12-23 | **not checked** | `pam_sss`, `pam_krb5`, `pam_systemd_home`, `pam_ldap`, `pam_winbind`, `pam_cap`, `pam_fprintd`, `pam_pwquality`, `pam_systemd`, `pam_lastlog2` |

Names of modules, options and results, defaults and the effect of options are taken from there as facts. The implementation is new and written in its own words. No code, no table and no text was copied, so no licence text of these projects is included. The PAM files in tests and examples were written for this package after the structure of such files in distributions.

For the review (reviewer-88, 2026-12-23), more of Linux-PAM 1.7.4, 1.5.3 and 1.3.1 was read for comparison: `pam_dispatch.c`, `pam_handlers.c`, `pam_misc.c`, `pam_line.c`, the code of most modules, their manual pages and `NEWS`. For modules of other projects, only summaries of public documentation that a web search gave.

**Files under other licences:** the author read no file that is under the GPL only. In the review, one short function each of `pam_keyinit.c` (GPL version 2 or later only) and `pam_issue.c` (LGPL version 2 or later) was shown by mistake, before the licence check was finished. Nothing was taken from them. What this package says about these two modules comes from their manual pages. `pam_mkhomedir`, `pam_loginuid.c` and the files for NIS in `pam_unix` were not opened.
