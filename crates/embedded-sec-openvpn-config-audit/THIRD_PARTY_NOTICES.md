# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Source code and documentation read, not copied. The files are listed in `../../specifications/openvpn-config-audit.md`.

| Project | Version | License | Review |
|---|---|---|---|
| OpenVPN | tags v2.4.12, v2.5.11, v2.6.24, v2.7.10 | GPL-2.0-only | Technical comparison done 2026-12-23 by reviewer-74; no lawyer was involved |
| OpenSSL | 3.0.15 | Apache-2.0 | read by reviewer-74 for the default checks of a certificate |

Names of options, their numbers of parameters and the versions that have them are quoted as facts.

**The comparison.** Runs of 5, 6 and 8 equal words were searched between 115 saved OpenVPN files (source, manual, change logs, samples) and this crate with its specification. What is equal are option names, names of TLS ciphers and certificate usages, example file names such as `ca.crt`, and short everyday phrases. The longest runs are lists of option names in alphabetical order. The code that splits lines and the checks of the whole text were read next to the original: other structure, names, order and messages. The files that only the reviewer read (`ssl_verify_openssl.c`, `proxy.c`, OpenSSL) were not part of the word search. This is a technical reading, not legal advice. The reviewer had read the original before writing fixes, as the author had.
