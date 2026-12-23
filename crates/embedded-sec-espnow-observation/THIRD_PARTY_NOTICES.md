# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | not read for this package; taken from the notices of `embedded-sec-arp-observation` (1.12.0, 2026-12-23) |
| libfuzzer-sys | fuzz harness only (`fuzz/`, separate package) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | same (0.4.13, 2026-12-23) |

No runtime dependencies. No third-party code or text is copied into this package.

Read for facts only (2026-12-23):

- ESP-IDF v6.1.1: `docs/en/api-reference/network/esp_now.rst` and `components/esp_wifi/include/esp_now.h` (source Apache-2.0; `docs/en/COPYRIGHT.rst` has no statement about the documentation text). `esp_now.h` also at v5.4 and v5.4.5. The `simple_sniffer` example.
- Espressif ESP-FAQ, ESP-NOW chapter.
- ESP-IDF issue 2833 and Hackaday.io log 154698: published captures of ESP-NOW frames. Not reproduced here.
- Nozomi Networks white paper on ESP-NOW: figures 10 and 12.
- `sp4rkie/espnow-sniff` and `sp4rkie/ultra-espnow-sniff` (Unlicense): observed behaviour.
- ESP-IDF v6.1.1 `components/wpa_supplicant/src/crypto/ccmp.c` (BSD, from hostap): how ESP-NOW frames are decrypted.
- hostap `wlantest/ccmp.c` and `src/ap/ieee802_11.c` (BSD): CCMP header layout and the list of robust action categories.
- `esp-radio` 1.0.0-rc.0 `sniffer.rs` (MIT OR Apache-2.0): FCS handling.

The text of IEEE 802.11 was not read. All frames in tests, example and fuzz target are synthetic.

ESP-NOW and ESP32 are names used by Espressif Systems. This package is not affiliated with Espressif.
