# Specification: wpa-supplicant-config-audit (research decision, no package)

> Experimental. This file describes a proposed extension; none of it is written as code. The existing crate that it
> extends has code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified
> claim. Not ready for production use.

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | EXTEND `embedded-sec-hostapd-config-audit` |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (research only, no crate) |
| Validation | NOT_RUN |
| Owner | agent-90 |
| Date checked | 2026-12-23 |

## Problem

The text of `wpa_supplicant.conf` decides how well a Wi-Fi client is protected. Its owner should be able to pass the text to
a `no_std` library and get typed findings, without any text from the file in the result.

## Why there is no new crate

`embedded-sec-hostapd-config-audit` in this repository already does this. Its public function

```rust
pub fn audit_wpa_supplicant<const N: usize>(text: &[u8]) -> Findings<N>;
```

reads the file, judges each `network` block, and has tests in `tests/supplicant.rs`. It is `no_std`, uses no heap, has no
runtime dependency and redacts secrets. The registry entry of this capability says that the crate "covers the access point
only". That is not correct.

A second crate would repeat the parser, the lists of names, the rating of secrets and most findings, under other codes. Two
judgements of the same line could then drift apart. What is missing fits into the existing structure.

## What exists already

Read in `src/supplicant.rs`, `src/names.rs`, `src/finding.rs` and the README. "Info only" means `HCA-SETTING-NOT-JUDGED`.

| Topic of the goal | Today |
|---|---|
| Blocks, comments, quotes, `P"..."`, hexadecimal values, long lines, repeated and unknown settings, missing brace | covered |
| Open network, WEP, WPA1, TKIP, weak defaults, OWE and its fallback | covered |
| WPA2 passphrase only, transition mode, management frame protection with `pmf` and `ocv` | covered |
| Missing CA, missing name check, MD5, LEAP and other outer methods without a certificate | covered |
| Passphrase: invalid length, published example, simple weakness, `ext:`, passphrase in a comment | covered |
| Control interface: other group, UDP; `update_config` | covered, as single findings |
| `phase1`, `phase2`, all settings of the inner certificate (`ca_cert2` and others) | Info only |
| `auto_interworking`, `wps_cred_processing`, `load_dynamic_eap`, engine and module paths, `openssl_ciphers`, `ext_password_backend`, `pac_file` | Info only |
| `cred` blocks | Low, contents not judged |
| `ca_cert="probe://"`, malformed `hash://server/...` | **silent if a name check is set** |
| No `ssid`; `priority`; login name without `anonymous_identity`; secrets in plain text; `ocsp` | **silent** |

## Evidence outside of this repository

crates.io API, 2026-12-23. Queries: `wpa_supplicant`, `wpa-supplicant`, `supplicant-rs`, `supplicant`, `wpactrl`, `wifi-ctrl`,
`wifi-station`, `wpa_supplicant config`, `wifi config audit`, `wifi lint`, `wpa config parser`. Negative results are not proof
of absence.

| Crate | Version, licence (Cargo.toml) | Reads the file? | Judges it? |
|---|---|---|---|
| [supplicant-rs](https://crates.io/crates/supplicant-rs) | 0.1.0, Apache-2.0 | no | no. 74 lines: an error type, module comments, no function |
| [wifi-station](https://crates.io/crates/wifi-station) | 0.10.1, MIT OR Apache-2.0 | writes it; reads back SSID and `key_mgmt=SAE` | no |
| [network](https://crates.io/crates/network) | 1.0.0, MIT | no; sends settings to the control socket | no |
| [wifi-ctrl](https://crates.io/crates/wifi-ctrl) | 0.3.0, Apache-2.0 | no; control socket | no |
| [wpactrl](https://crates.io/crates/wpactrl) | 0.5.1, MIT | no; control socket | no |
| [supplicant](https://crates.io/crates/supplicant) | 0.1.1, MIT/Apache-2.0 | no; D-Bus | no |
| [wpa_core](https://crates.io/crates/wpa_core) | 33.0.0, licence not checked | description only: a supplicant without this file | not opened |

The first six were searched for the words of the format in their source; they were not read completely. One web search for
linters found no tool for this file. Lynis and OpenSCAP were not checked.

## Facts for the extension

Source: hostap commit `6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5`, the one that the existing crate uses, and the tags
`hostap_2_10`, `hostap_2_11` and `hostap_2_12` where stated. Paths are relative to <https://git.w1.fi/cgit/hostap/>.

1. **No `ssid`.** Such a block matches any access point only if that one announces neither WPA nor RSN. An access point with
   WPA never matches it, except during WPS or if `bssid` is set and equal (`wpa_supplicant/events.c`, the test of the SSID).
   The danger is therefore `key_mgmt=NONE` without `ssid`, not every block without `ssid`.
2. **`probe://`** never leads to a login: the certificate is refused on purpose after it was reported
   (`src/crypto/tls_openssl.c`). It is a setting that cannot work, not a login without a check.
3. **`hash://`** must be `hash://server/sha256/` and 64 hexadecimal digits. Anything else ends the TLS setup with an error (same
   file). Other TLS libraries were not read.
4. **`phase1` and `phase2`** are searched for words such as `tls_disable_tlsv1_0=0` at any position, not split into words
   (`src/eap_peer/eap_tls_common.c`). If the text has both `=1` and `=0` for TLS 1.0, 1.1 or 1.2, `=0` counts, since it is
   tested later. For `phase2_auth` in PEAP and TTLS the order is 0, 1, 2 and the first match counts.
5. **TLS 1.0 and 1.1.** `=0` switches the version on against the policy of the system. Without the word the library decides;
   the text does not show it. TEAP switches both off unless the word is there.
6. **`tls_disable_time_checks=1`** accepts expired certificates. **`allow_unsafe_renegotiation=1`** and **`tls_allow_md5=1`**
   lower the protection of the tunnel. **`allow_canned_success=1`** accepts a success message without a login and is meant for
   cable (example file).
7. **`phase2_auth`** (inner login required) is 1 by default in 2.11 and 2.12 for PEAP and TTLS. The word does not occur in the
   two source files of 2.10. The ChangeLog of 2.11 names PEAP only.
8. **`fast_provisioning`**: 1 and 3 allow a PAC from a server that was not authenticated, 2 allows only authenticated
   provisioning (example file). The number is read with `atoi`.
9. **Inner certificate.** Without `ca_cert2` and `ca_path2` the certificate of an inner EAP-TLS is not checked. This matters
   only if the inner method uses TLS.
10. **`password=hash:`** needs exactly 32 hexadecimal digits (`wpa_supplicant/config.c`). It works for MSCHAPv2 and MSCHAP and is
    as useful to a thief as the password for these methods.
11. **`auto_interworking=1`** selects networks from `cred` blocks if no `network` block matches (example file). `ca_cert` of the
    `cred` block is handed over only if it is set (`wpa_supplicant/interworking.c`).
12. **Libraries.** 2.12 has the build option `CONFIG_TLS_ENGINE_TRUSTED_PATH`, off by default, which checks owner and mode of
    engine and module files. The text shows only a path, so a "writable place" can be recognised by its beginning only.
13. **Defaults.** `proto` is WPA and RSN, `key_mgmt` is PSK and 802.1X, `pairwise` and `group` are CCMP and TKIP in 2.10, 2.11 and
    2.12; only CCMP in builds with `CONFIG_NO_TKIP` (`wpa_supplicant/config_ssid.h`). The removal of TKIP is a build option, not
    a default. WEP is off in default builds since 2.10 (ChangeLog).
14. **Higher `priority`** is tried first. Inside a group the program looks at security and signal (example file).

## Proposed findings

Severities are a proposal of this repository, not taken from a standard. They follow the existing scale: High for "anybody can
read, join or pose as the network", Medium for a weak protection.

| Proposed code | Severity | When |
|---|---|---|
| `HCA-SSID-ANY` | High | `key_mgmt` allows `NONE`, no `ssid`, no `bssid`. In addition to `HCA-OPEN` |
| `HCA-CA-UNUSABLE` | Medium | `ca_cert` is `probe://`, or `hash://` not in the form of fact 3. The login fails |
| `HCA-TLS-OLD` | Medium | TLS 1.0 or 1.1 switched on in `phase1`, or in `phase2` with an inner TLS method |
| `HCA-TLS-CHECK-WEAK` | Medium | one of the first three words of fact 6 |
| `HCA-CANNED-SUCCESS` | Medium | `allow_canned_success=1` in a Wi-Fi network |
| `HCA-INNER-AUTH-OFF` | Medium | `phase2_auth=0` for PEAP or TTLS |
| `HCA-INNER-PLAINTEXT` | High without a checked server, else Info | inner PAP or GTC: the server sees the password |
| `HCA-INNER-CA-MISSING` | Medium | inner TLS method without `ca_cert2` and `ca_path2` |
| `HCA-PAC-UNAUTHENTICATED` | Medium | `fast_provisioning` 1 or 3 with FAST |
| `HCA-IDENTITY-CLEAR` | Info | tunnel method with `identity` but no `anonymous_identity` |
| `HCA-SECRET-IN-TEXT` | Info, once per file | a passphrase, key, password or `hash:` value is in the file |
| `HCA-WEAK-PREFERRED` | Medium | an open or WEP network has a higher `priority` than a protected one |
| `HCA-JOINS-BY-CREDENTIAL` | Low | `auto_interworking=1` and a `cred` block |
| `HCA-LIBRARY-PATH` | Medium for `/tmp`, `/var/tmp`, `/dev/shm`, `/home` or a relative path, else Info | `load_dynamic_eap`, engine and module paths |

Comparison: `eap-policy` rates an exposed identity Low from a recorded login. Here it is Info, because a setting is not yet a
login and the name may be one that says nothing. `openwrt-config-audit` rates an open network of a client Medium, the existing
crate High; the extension keeps the existing value.

Left out: `ap_scan`, `bgscan`, `autoscan`, `mac_addr`, `preassoc_mac_addr` (privacy or driver matters, no reliable judgement);
`sae_pwe` and `ocsp` at their defaults (hint without a clear defect); `p2p_*` (not judged yet, but silent today: at least
`HCA-SETTING-NOT-JUDGED` should replace the wildcard); one finding that joins `update_config` and the control interface, since
both single findings exist; `@abstract:` control sockets, which concern the global interface given on the command line.

## Points for the implementation

- `FindingKind` and `Field` are `#[non_exhaustive]`, so new variants do not break callers.
- The bit sets are `u64` and `Field` has 52 variants, so 12 remain. Use one state for all words of `phase1`, or `u128`.
- `HCA-WEAK-PREFERRED` needs the highest priority of the weak and of the protected networks. The text is already read twice; two
  numbers from the first pass are enough, so the number of networks stays unlimited.
- `HCA-INNER-PLAINTEXT` has two severities, but severity depends on the kind alone today. Use two kinds.
- `phase1` with escapes or as hexadecimal digits must stay "not judged", not silent.
- `src/names.rs` has to lose the names that are judged; its test for double entries does not notice a name that is also a `Field`.
- Existing expectations change: `EAP_CLIENT` in `tests/common/mod.rs` has a password in plain text and no
  `anonymous_identity`, `hash://server/sha256/00` in `tests/supplicant.rs` becomes unusable, and `good_configurations` must say
  which Info findings remain.
- The README of the crate promises that one good client block gives no finding. `HCA-SECRET-IN-TEXT` changes that promise.

## Non-goals

Opening files, a control socket or a radio; guessing or rating passphrases beyond the existing rules; repeating text from the
input; naming the version of the program, which the text does not show.

## Invariants, limits, errors, dependencies

As in `specifications/hostapd-config-audit.md`. No new dependency.

## Licensing rationale

hostap is under the BSD licence without the advertising clause: `COPYING` and `README` of the commit above. Facts were
read; no code, comment or example was copied. NetworkManager, iwd, connman, netifd and OpenWrt sources were not opened.

## Synthetic examples

```text
network={
	key_mgmt=NONE
}
```

Today: `HCA-OPEN`. With the extension also `HCA-SSID-ANY`.

## Acceptance cases of the extension

1. `key_mgmt=NONE` without `ssid` and `bssid` gives `HCA-SSID-ANY`; `key_mgmt=SAE` without `ssid` does not.
2. `ca_cert="probe://"` with `domain_match` gives a finding. Today it gives none.
3. `phase1="tls_disable_tlsv1_0=1 tls_disable_tlsv1_0=0"` gives `HCA-TLS-OLD`.
4. `phase2="auth=PAP"` in TTLS: High without `ca_cert`, Info with a CA and a name.
5. `fast_provisioning=2` gives no `HCA-PAC-UNAUTHENTICATED`, 1 and 3 do.
6. An open network with `priority=5` next to a protected one with `priority=1` gives one finding, in either order of the blocks.
7. No output contains text from the input, also for damaged values of `phase1`.

## Validation status

NOT_RUN.
