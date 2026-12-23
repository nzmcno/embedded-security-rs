# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23 (1.12.0) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23 (0.4.13; the archive holds no NCSA text file) |

No runtime dependencies. No code was copied from any dependency, crate or tool.

Publications consulted for facts (formats, code points, status), not copied:

- RFC 3748, 4186, 4187, 4851, 5216, 5281, 5931, 7542, 8996, 9048, 9140, 9190, 9427, 9846, 9930, 9965.
- IANA, "Extensible Authentication Protocol (EAP) Registry", last updated 2026-12-03.
- Microsoft Security Advisory 2743314 of 2012-08-20 (about MS-CHAPv2 in PPTP).
- CVE-2003-1096, CVE-2019-9495, CVE-2019-9497, CVE-2019-9498, CVE-2019-9499, CVE-2023-52160.
- Cited but not read: RFC 6696 and RFC 8701 (known through the IANA registry and other RFCs).

IEEE 802.1X was not read. No text of it is reproduced.

Software read for behaviour, not copied:

- hostapd/wpa_supplicant (BSD-3-Clause), commit `6ab70d2cb837955e4b5c73ed98696652880b6b44`: `src/common/eapol_common.h`,
  `src/eapol_supp/eapol_supp_sm.c`, `src/eap_peer/{eap,eap_leap,eap_peap,eap_teap,eap_tls_common}.c`,
  `src/eap_common/eap_common.c`, `src/eap_server/{eap_server.c,eap_server_tls_common.c,eap_sim_db.h}`,
  `wpa_supplicant/wpa_supplicant.conf`.
- ESP-IDF, commit `910013c2c49e0c1fd10448d788b15ef71490a592`: `esp_eap_client.h`, `esp_eap_client.c`,
  `tls_mbedtls.c` and `src/eap_peer/eap.c` of the component `wpa_supplicant`.
- Published sources of the crates compared in the specification.

No source of Wireshark or FreeRADIUS was opened.
