# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, as recorded in `tasks/AGENT_BRIEF.md` (no NCSA text file in the archive); not checked again for this package |

No runtime dependencies.

Read, not copied:

| Project | Version | License | Use |
|---|---|---|---|
| hostap (hostapd, wpa_supplicant), https://git.w1.fi/cgit/hostap/ | commit 6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5 | BSD-3-Clause (`COPYING`) | behaviour of the parsers, names of settings, published example secrets |
| hostap, parts of `src/eap_peer/`, `src/crypto/tls_openssl.c`, `wpa_supplicant/events.c` and `config_ssid.h` | tags hostap_2_9, hostap_2_10, hostap_2_11, hostap_2_12, read 2026-12-23 | the same | differences between versions |
| FreeRADIUS, `raddb/clients.conf` of v3.2.x | read 2026-12-23 | GPL-2.0 project; only this configuration file was opened | one example secret, quoted as a fact |
| ESP-IDF, softAP example of v5.3 | read 2026-12-23 | Apache-2.0 project | one example passphrase, quoted as a fact |

The example secrets are in `src/secret.rs`. The names of settings are in `src/names.rs` and `src/field.rs`.
