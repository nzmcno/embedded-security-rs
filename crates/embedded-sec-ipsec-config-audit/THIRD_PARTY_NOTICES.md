# Third-party notices

Experimental. Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Documentation read on 2026-12-23, not copied:

| Source | Version | License of the project | What was read |
|---|---|---|---|
| https://docs.strongswan.org | current | GPL-2.0-or-later | settings, proposals, logging, security recommendations, plugins |
| manual pages on https://manpages.debian.org | 5.5.1 to 6.2.0 | GPL-2.0-or-later | `swanctl.conf`, `strongswan.conf`, `ipsec.conf`, `ipsec.secrets` |
| https://strongswan.org/blog/ | release announcements | not stated in what was read | changes of defaults |
| RFC 7296, 8221, 8247, 8784, 9370, 9395 | | IETF Trust | requirements for algorithms and pre-shared keys |

The license is the one named in the task for this package; the license file was not read. Names of settings and algorithms, defaults and their effects are taken from the documentation as facts. Secrets that it prints as examples are kept as 64-bit fingerprints only.

**Not read:** the source code, example configurations, tests and scripts of strongSwan, Libreswan and Openswan.
