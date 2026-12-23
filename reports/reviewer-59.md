# reviewer-59 — hostapd-config-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits were made with an inline Python replacement that ran no repository code. The
compile statement is an **estimate**.

| Package | Compile errors | Logic errors fixed | Severities changed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-hostapd-config-audit | 0 found | 4 | 4 | high |

## Source used for comparison

hostap commit `6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5` (2.13-devel, BSD-3-Clause), downloaded to the session scratchpad and
read for facts only: `hostapd/config_file.c`, `src/ap/ap_config.c`, `src/utils/config.c`, `src/utils/common.c`,
`src/common/wpa_common.[ch]`, `wpa_supplicant/config_file.c`, `config.c`, `wpa_supplicant.c`, the control interface files and
both annotated example files. Nothing was copied.

## Fixed: logic

1. `src/hostapd.rs:546`, `judge_ciphers`: TKIP as group cipher did not count for the 6 GHz rule. hostapd refuses it
   (`hostapd_config_check_bss_6g`). `HCA-6GHZ-REFUSED` was missing.
2. `src/hostapd.rs:405`: an empty `ap_pin=` was reported as `HCA-AP-PIN-STATIC`. hostapd removes the PIN.
3. `src/hostapd.rs:415`: `ctrl_interface=udp` gave no finding in `hostapd.conf`, only `udp:` did. A build with UDP control
   opens its default port. The client side already recognised it.
4. `src/names.rs:15`: `eap_authenticator` was listed as harmless. It is the old name of `eap_server`, which is "not judged".

## Fixed: severities (`src/finding.rs`, `describe`)

| Finding | Before | Now | Reason |
|---|---|---|---|
| `HCA-PSK-ONLY` | Info | Low | WPA2 alone ranked below WPA2 next to WPA3 (Low) |
| `HCA-LEGACY-DEFAULT` | Low | Medium | the default accepts WPA1 and TKIP; the same written out is Medium, as is `HCA-TKIP-DEFAULT` |
| `HCA-EAP-METHOD-WEAK` | Medium | High | no certificate at all ranked below a missing `ca_cert` (High) |
| `HCA-MFP-NOT-REQUIRED` | Medium | Low | WPA3 with optional protection ranked above WPA2 without any (Low) |

These four are my judgement of the rule "less protection never ranks below more". `HCA-LEGACY-DEFAULT` is the most debatable:
nearly every simple client file now has a Medium finding.

## Fixed: documentation

- README: tables; advice for `HCA-MFP-NOT-REQUIRED`, `HCA-LEGACY-DEFAULT` and `HCA-OWE-FALLBACK`, each of which can lock out a
  client; option order in `sae_password`; `bridge_hairpin` and `per_sta_vif` next to `ap_isolate`.
- README, design and specification: "an unknown setting always gives a finding" was wrong for names such as `he_xyz` or
  `p2p_xyz`, of which only the beginning is known.

Tests added: 1 unit test (order of severities, 16 pairs) and 5 cases in `tests/hostapd.rs`.

## Checked without a finding

- Compile check: lifetimes of the `dyn FnMut` output, borrows in `note`, inference of the expectation tables, exhaustive
  matches, bit indices of `Field`, MSRV 1.81.
- Parsers: line pieces of 4095, 1023, 1999 and 255 bytes, NUL, comments, quotes, `atoi` and `strtol`, block starts, `bss=`,
  defaults, passphrase and key lengths, WEP keys, cipher and EAP lists.
- `ocv=1` with `pmf=0` on a client: `wpas_get_ssid_pmf` raises the protection to optional, as the crate assumes.
- Names compared by text search with both parsers: no name missing outside testing options.
- Redaction: findings hold enum values, line and network numbers. No text and no length.
- Example secrets: all found again in the stated sources (hostap, FreeRADIUS 3.2 `clients.conf`, ESP-IDF 5.3 softAP).
- License files are identical to those in the root.

## Open

- Refused by hostapd without a finding here: `ieee8021x=1` without login server; `auth_server_shared_secret` before
  `auth_server_addr`; `wep_key_len_*` with WPA. The README says that only some combinations are reported.
- `ca_cert_id` alone gives `HCA-CA-MISSING` (too strict, not silent).
- Comments: only `#psk="…"` at the start of a line in `wpa_supplicant.conf` is noticed, not one behind a value and not
  `#wpa_passphrase=` in `hostapd.conf`.
- Expected values of the tests were traced around the changes and for a selection of the rest, not for all.
- Nothing was compared with a running program.
