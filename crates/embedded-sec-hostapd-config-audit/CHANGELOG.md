# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `hostapd.conf` and `wpa_supplicant.conf` with findings by line and network, rating of secrets without returning them, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After an independent static review: `group_cipher=TKIP` now gives `HCA-6GHZ-REFUSED` in the 6 GHz band; an empty `ap_pin=` removes the PIN; `ctrl_interface=udp` is recognised in `hostapd.conf`; `eap_authenticator` gives `HCA-SETTING-NOT-JUDGED`. Severities: `HCA-PSK-ONLY` Info to Low, `HCA-LEGACY-DEFAULT` Low to Medium, `HCA-EAP-METHOD-WEAK` Medium to High, `HCA-MFP-NOT-REQUIRED` Medium to Low.
- `audit_wpa_supplicant` judges more. The API did not change; `FindingKind` and `Field` have new variants.
  - New codes for networks: `HCA-SSID-ANY`, `HCA-WEAK-PREFERRED`, `HCA-JOINS-BY-CREDENTIAL`, `HCA-LIBRARY-PATH`, `HCA-LIBRARY-PATH-WRITABLE`.
  - New codes for logins: `HCA-CA-UNUSABLE`, `HCA-INNER-PLAINTEXT-UNVERIFIED`, `HCA-INNER-PLAINTEXT`, `HCA-INNER-CA-MISSING`, `HCA-TLS-OLD`, `HCA-TLS-CHECK-WEAK`, `HCA-CANNED-SUCCESS`, `HCA-INNER-AUTH-OFF`, `HCA-PAC-UNAUTHENTICATED`, `HCA-IDENTITY-CLEAR`.
  - `phase1`, `phase2`, `ca_cert2`, `ca_path2`, `auto_interworking` and the library paths no longer give `HCA-SETTING-NOT-JUDGED` for their presence alone.
  - A malformed `ca_cert="hash://server/…"` was accepted in silence and now gives `HCA-CA-UNUSABLE`. A hash written as hexadecimal digits or with escapes is recognised.
  - `p2p_*` settings are known by their whole names and give `HCA-SETTING-NOT-JUDGED`; a misspelled one gives `HCA-KEY-UNKNOWN`. Before, both were silent.
  - Refused or repeated values of `ssid`, `bssid`, `priority`, `disabled`, `identity`, `anonymous_identity`, `private_key2` and `interworking` are reported.
  - The results of `audit_hostapd` are the same.
- After an independent static review of this extension: `HCA-PAC-UNAUTHENTICATED` Medium to High; `phase1` and `phase2` give `HCA-SETTING-NOT-JUDGED` also if an unknown word follows another one without a space, as in `peapver=0,crypto_binding=0`; five names of older versions (`osu_dir`, `ca_cert2_id`, `cert2_id`, `engine2_id`, `key2_id`) are no longer unknown. README: advice for a missing server name and for devices without a clock, limits of the name check.
