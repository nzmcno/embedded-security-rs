# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `hostapd.conf` and `wpa_supplicant.conf` with findings by line and network, rating of secrets without returning them, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After an independent static review: `group_cipher=TKIP` now gives `HCA-6GHZ-REFUSED` in the 6 GHz band; an empty `ap_pin=` removes the PIN; `ctrl_interface=udp` is recognised in `hostapd.conf`; `eap_authenticator` gives `HCA-SETTING-NOT-JUDGED`. Severities: `HCA-PSK-ONLY` Info to Low, `HCA-LEGACY-DEFAULT` Low to Medium, `HCA-EAP-METHOD-WEAK` Medium to High, `HCA-MFP-NOT-REQUIRED` Medium to Low.
