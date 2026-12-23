# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit_config
cd fuzz && cargo +nightly fuzz run audit_configs -- -max_total_time=300
```

## Comparison with the real programs

On a test machine of your own, with secrets made for the test:

1. Build hostapd and wpa_supplicant from the commit in the README. Load the texts of `tests/hostapd.rs` and `tests/supplicant.rs` and note which are refused. Each refused text should have a finding, except for the combinations that the README names.
2. For accepted texts, compare the state shown by `hostapd_cli status`, `get_config` and `wpa_cli status` with the findings: open or not, ciphers, key management.
3. Load the annotated `hostapd.conf` and `wpa_supplicant.conf` of the same commit, with all examples enabled in turn. No setting should be reported as unknown, except testing options.
4. Measure type sizes, stack and flash on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

38 unit tests, 52 integration tests (6 of them property tests), 1 example in the documentation, 1 fuzz target.

- `src/text.rs`: line numbers, line ends, comments and quotes, splitting, escapes and hexadecimal digits, search for words.
- `src/eap.rs`: words of `phase1`, inner methods as PEAP and EAP-TTLS read them, words that are not judged, forms of `ca_cert`.
- `src/value.rs`: numbers of both programs, key management methods, ciphers.
- `src/secret.rs`: rules and their limits, all examples, keys, PIN.
- `src/field.rs`, `src/names.rs`: exact names; each name is in one list only and there once; every setting has its own bit.
- `src/finding.rs`: messages, locations, full list, unique codes, order of severities.
- `src/hostapd.rs`, `src/supplicant.rs`: end of an SAE password, quotes, starts of blocks, versions, forms of text, addresses, places of libraries.
- `tests/hostapd.rs`: spellings of `wpa`, ciphers and defaults, secrets, SAE and OWE, management frames, 802.1X, several networks, WEP, WPS, 6 GHz, other drivers, encodings, long lines.
- `tests/supplicant.rs`: defaults and `pmf`, old protocols, open networks, secrets and comments, server verification, login methods, networks without a name, priorities, `cred` blocks, blocks, global settings, encodings, long lines.
- `tests/supplicant_login.rs`: words of `phase1` in three forms, inner methods, certificates, login names.
- `tests/redaction.rs`: output for intact, truncated and damaged texts and for secrets in wrong places, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and lines, consistent counts, output independent of the passphrase, no network without `wpa` is accepted, same findings for another order of settings and blocks, words of `phase1` at any position.
- `fuzz/fuzz_targets/audit_configs.rs`: the same counts and the last property on arbitrary bytes.

## Static review (independent)

**This review does not cover the later extension of `audit_wpa_supplicant` by agent-92** (2026-12-23): `src/eap.rs`, `text::Decoded`, `FieldSet`, the 15 codes named in the changelog, and their tests. Another reviewer looked at them, see the next section.

Reviewer: reviewer-59. Date: 2026-12-23. Method: reading and tracing by hand. Nothing was compiled or run.

Checked:

- All source, test, example and fuzz files, read as a compiler. No compile error found.
- Line reading, comments, quotes, block starts, numbers, defaults, key management, ciphers, secrets, WPS and management frames against the source of hostap at the commit in the README.
- Names of settings: compared by text search with the parsers of both programs. All names outside testing options are known, except that some groups are known by their beginning only.
- Example secrets: all 14 passphrases, 3 keys and the PIN found again in the sources named in `src/secret.rs`.
- Findings hold enum values, line and network numbers only.
- Expected values of the tests: those next to the changes and a selection of the others, not all.

Fixed:

- `group_cipher=TKIP` in the 6 GHz band gave no `HCA-6GHZ-REFUSED`.
- `ap_pin=` without a value was reported as a PIN that never changes. hostapd removes the PIN.
- `eap_authenticator`, the old name of `eap_server`, and `ctrl_interface=udp` in `hostapd.conf` were accepted without a finding.
- Severities that ranked less protection below more: `HCA-PSK-ONLY`, `HCA-LEGACY-DEFAULT`, `HCA-EAP-METHOD-WEAK`, `HCA-MFP-NOT-REQUIRED`.
- README: advice for three findings, which can lock out a client; order of options in `sae_password`; names known by their beginning; bridge settings.

Open:

- hostapd refuses these without a finding here: `ieee8021x=1` without a login server, `auth_server_shared_secret` before `auth_server_addr`, `wep_key_len_*` with WPA.
- `ca_cert_id` alone gives `HCA-CA-MISSING`.
- A passphrase in a comment is noticed only as `#psk="…"` at the start of a line in `wpa_supplicant.conf`.

## Static review of the extension (independent)

Reviewer: reviewer-90. Date: 2026-12-23. Scope: the extension of `audit_wpa_supplicant` by agent-92 only. Method: reading and tracing by hand. Nothing was compiled or run.

Checked:

- The new and changed source, test, example and fuzz files, read as a compiler for Rust 1.81. No compile error found.
- `phase1`, `phase2`, `ca_cert`, `priority`, blocks without `ssid`, `cred` blocks and `anonymous_identity` against the source of hostap at the commit in the README. The tags 2.9 to 2.12 were compared mostly by searching for the words and conditions, not read completely.
- Names of the global and network settings, by text search with the four tags and the commit. The 36 `p2p_*` names are complete.
- `audit_hostapd`: only the type of the bit set changed, not the lists of names, the rules or the severities. So the results are the same.
- Findings hold enum values, line and network numbers only.
- Expected values: nearly all cases of the new and changed tests in `tests/supplicant.rs` and `tests/supplicant_login.rs`, with their order. The two new property tests were thought through; no false failure found.

Fixed:

- `HCA-PAC-UNAUTHENTICATED` was Medium, although it opens the login to strangers in spite of `ca_cert`. Now High, like `HCA-CA-MISSING`.
- `phase1="peapver=0,crypto_binding=0"` hid the second word. wpa_supplicant finds it at any position. Now `HCA-SETTING-NOT-JUDGED`.
- Five names of older versions were reported as unknown: `osu_dir`, `ca_cert2_id`, `cert2_id`, `engine2_id`, `key2_id`.
- README: no advice for `HCA-SERVER-NAME-MISSING`; no safe way for devices without a clock; nothing about public authorities and weak name checks.

Open:

- The value of a name check is not judged. `domain_suffix_match="org"` with a public authority gives no finding.
- An inner login with TLS and `ca_cert2`, but without `domain_match2` or a similar setting, gives no finding.
- With `engine` and `ca_cert_id`, `ca_cert` has no effect. The only sign is `HCA-SETTING-NOT-JUDGED` for `ca_cert_id`.
- Too strict: `NONE` next to a method for WPA, `ieee80211w=2` in an open block, and `bssid_accept` without `ssid` count as an open network.
- A login block without `eap` gives no finding about the missing setting.
- An over-long `ssid` in hexadecimal digits is not noticed if a zero byte comes first.
- Not compared: the code of hostap for TLS libraries other than OpenSSL, and patched versions of vendors.
