# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| xmlparser | runtime, without default features | 0.13.6 | MIT OR Apache-2.0 | https://crates.io/crates/xmlparser | 2026-12-23: crates.io lists both; the archive has `LICENSE-MIT` (read, copyright 2018 Reizner Evgeniy) and `LICENSE-APACHE` (not opened). No dependencies |
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

Whoever distributes a program with this crate has to include the license of `xmlparser`.

## Read, not copied

Read on 2026-12-23:

| Text | Remark |
|---|---|
| dbus-daemon(1), `busconfig.dtd`, the D-Bus specification, `SECURITY.md` and the `NEWS` files of dbus | **The source code of dbus (AFL-2.1 OR GPL-2.0-or-later) was not opened**, nor its configuration files |
| dbus-broker **37**, Apache-2.0 according to its `LICENSE`, `README.md` and `AUTHORS`: `src/launch/config.c`, `config.h`, parts of `src/launch/policy.c` and `src/bus/policy.c`, manual, wiki page "Deviations" | read for behaviour |
| dbus-broker, **main branch, GPL-3.0-or-later**: about 760 lines of `src/launch/policy.c` | **opened by mistake.** The license was changed for the coming version 38, and this was noticed only afterwards. The copy was deleted, and version 37 was read instead. Every statement about dbus-broker here rests on 37 |
| README, list of findings and description of the evaluation of `lamco-dbus-tools` 0.4.3 (MIT OR Apache-2.0) | statements about dbus-daemon, named as such |
| openwall oss-security on CVE-2014-8156, freedesktop bug 18961, descriptions of three lintian checks | advice on rules without a destination |

Read by the independent reviewer (reviewer-85) on 2026-12-23: dbus-daemon(1), the D-Bus specification and the `NEWS` files of dbus; of dbus-broker **37** (Apache-2.0, `LICENSE` and `AUTHORS` read first) `README.md`, `NEWS.md`, `src/launch/config.c`, `config.h`, `policy.c`, `policy.h` and `src/bus/policy.c`; its wiki page "Deviations" and the text of pull request 462; the source of `xmlparser` 0.13.6; `docs/reference/policy-evaluation.md` of `lamco-dbus-tools` 0.4.3; the part about encodings in the reference manual of Expat (MIT). No source of dbus and nothing of the main branch of dbus-broker.

No code, text or example was copied from any of them. Names of elements, attributes, limits and mechanisms are quoted as facts. The example texts in this package were written for it.
