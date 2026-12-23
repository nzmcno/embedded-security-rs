# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

## Read, not copied

**No author or reviewer of this package opened the source code of SWUpdate (GPL-2.0-only) or libconfig (LGPL-2.1).**

Another agent (an AI model), agent-86, read the source of SWUpdate in the releases 2022.12 to 2026.12.1 and wrote down names, forms, places, first versions and effects of settings in own words, in `reports/agent-86.md` of the repository. No code, comment or example value was handed over. It did not work on this package. agent-89 changed this package after that report and opened neither the source nor the files that agent-86 had saved.

agent-89 and reviewer-87 also read `examples/configuration/swupdate.cfg` from the tag 2026.12.1 of https://github.com/sbabic/swupdate. Its header says CC0-1.0. Nothing was copied from it; names of libraries for `digest-provider` come from it.

Read on 2026-12-23 by agent-79, and in part again by reviewer-80, agent-89 and reviewer-87:

| Text | Remark |
|---|---|
| SWUpdate documentation, 2026.12.1, https://sbabic.github.io/swupdate/ | The pages about handlers and suricatta reproduce interface files of the program. Only names of handlers were used |
| SWUpdate release notes, 2016.07 to 2026.12.1 | first versions of settings |
| Advisories GHSA-9r86-v62q-p96r, GHSA-68fx-rv4m-vh4r, GHSA-p837-xh6v-hmff | They quote a few lines of the program. Only the affected versions and settings were used |
| CVE-2026-109399, CVE-2025-41259, CVE-2026-28525 in the NVD | |
| libconfig manual, 1.8.3 | syntax |
| U-Boot documentation, "Boot Count Limit" | names and meaning of variables |
| docs.updatefactory.io, developer.technexion.com | names of settings of `suricatta` |
| RFC 8259, RFC 7512 | JSON, PKCS#11 URI |

The documentation of SWUpdate is GPL-2.0-only, as the headers of two of its source files say (`doc/source/swupdate.rst` and `suricatta.rst`, release 2026.12.1, according to `reports/agent-86.md`). The headers of its other files were not checked. Only facts were taken from it. No text or example was copied. Names of settings, handlers, variables and values are quoted as facts. The example texts in this package were written for it.
