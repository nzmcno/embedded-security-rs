# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, local registry source 1.12.0 `Cargo.toml` (license file not inspected: UNVERIFIED) |
| libfuzzer-sys | fuzz (separate `fuzz/` package) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | not inspected at the resolved version: UNVERIFIED (repository licensing standard accepts NCSA for fuzz-only packages) |

No runtime dependencies.

Crates read for gap analysis only (no code copied): `ieee80211` 0.5.9
(MIT OR Apache-2.0), `radiochron` 0.6.0 (MIT OR Apache-2.0),
`packet-dissector-ieee80211` 0.6.3 (MIT OR Apache-2.0), `libwifi` 0.5.0
(MIT OR Apache-2.0). GPL tools (Kismet, Wireshark) were not consulted.

Specifications and documents consulted (cited, not copied; see `docs/design.md` for URLs):

- IEEE Std 802.11-2020: 9.2.4.1 (Frame Control), 9.3.3 (management frame format), 9.3.3.3/9.3.3.5/9.3.3.10/9.3.3.12 (Beacon, Disassociation, Probe Response, Deauthentication bodies), 9.4.1.4 (Capability Information), 9.4.1.7 (Reason Code), 9.4.2.2 (SSID), 9.4.2.4 (DS Parameter Set), 9.4.2.24 (RSNE), 9.4.2.55 (Management MIC element), 11.13 (SA Query), 12.6.19 (robust management frame protection) — paraphrased; clause numbers taken from public summaries.
- IEEE Std 802-2014, clause 8 (MAC address I/G and U/L bits) — paraphrased.
- Cisco and Meraki 802.11w/MFP configuration guides; Juniper Mist and Cisco reason-code references; Espressif ESP-IDF Wi-Fi sniffer documentation and public `esp_wifi_types_*.h` headers (Apache-2.0; field meanings only).
- Schepers, Ranganathan, Vanhoef, WiSec 2022; Bellardo & Savage, USENIX Security 2003; Jana & Kasera, MobiCom 2008 / IEEE TMC 2010.
