# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source and documentation read, not copied:

| Project | Version | License | What was read |
|---|---|---|---|
| lighttpd | tag `lighttpd-1.4.85`, commit `4852959e67ef51ea68084984400d3264b854c97d` | BSD-3-Clause, by its file `COPYING` | in `src`: `configfile.c`, `configparser.y`, `configfile-glue.c`, `network.c`, `server.c`, `plugin.c`, `request.c`, `array.c`, `gw_backend.c` and the files `mod_*.c`, most of them in parts; `NEWS`; configuration files in `doc/config` |
| lighttpd | single files of 1.4.45, .49, .50, .54, .55, .56, .59, .63, .64, .65, .67, .68, .77 and .84 | BSD-3-Clause, not checked again for each release | versions of `configfile.c`, `server.c` and `mod_openssl.c`, to find when defaults changed, and lists of the names of files |
| lighttpd | `network.c` and `mod_openssl.c` of 1.4.64, .65, .69 and .70, read in the static review | BSD-3-Clause, not checked again for each release | which sockets use TLS |
| lighttpd | tag `lighttpd-1.4.85`, read again after the review | BSD-3-Clause, by its file `COPYING` | `mod_openssl.c`, `mod_boringssl.c`, `mod_gnutls.c`, `mod_mbedtls.c`, `mod_nss.c`, `mod_wolfssl.c`, `mod_extforward.c`, `mod_access.c`, `mod_auth.c`, `mod_redirect.c`, `mod_cgi.c`, `mod_ssi.c`, `gw_backend.c`, `request.c`, `network.c`, `configfile.c`, `configfile-glue.c`, `configparser.y`, `NEWS`, in parts |
| lighttpd | `network.c` of 1.4.45, .56, .64 and .65; `mod_extforward.c` of 1.4.45 and .46; `mod_openssl.c` of 1.4.50, .55, .59, .63, .67 and .68, read after the review | BSD-3-Clause, not checked again for each release | blocks with the same address, forwarded scheme, certificate of a block |
| lighttpd | tag `lighttpd-1.4.85`, read in the second static review | BSD-3-Clause, by its file `COPYING` | `network.c`, `configparser.y`, `configfile-glue.c`, `request.c`, `mod_access.c`, `mod_extforward.c`, `mod_openssl.c`, `mod_cgi.c`, `gw_backend.c`, in parts |
| lighttpd | `network.c` of 1.4.45, .46, .50, .54 and .56; `mod_openssl.c` of 1.4.50, .55, .59, .63, .64, .67 and .68, read in the second static review | BSD-3-Clause, not checked again for each release | the same points |
| lighttpd wiki | 2026-12-23 | not stated on the pages read | the pages named in `../../specifications/lighttpd-config-audit.md` |

Option names, module names, defaults and the effect of options are taken from there as facts. The implementation is new and written in its own words. No code and no text was copied, so no licence text of lighttpd is included.

**Not read:** copyleft sources.
