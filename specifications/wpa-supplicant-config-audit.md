# Specification: wpa-supplicant-config-audit (extension of an existing package)

> Experimental. The extension is written as code in `crates/embedded-sec-hostapd-config-audit/`. Code and tests authored but
> not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | EXTEND `embedded-sec-hostapd-config-audit` |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review; independent static review by reviewer-90) |
| Validation | NOT_RUN |
| Owner | agent-90 (research), agent-92 (facts checked and corrected, code) |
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
runtime dependency and redacts secrets. The registry entry of this capability first said that the crate "covers the access
point only". That was not correct and has been changed.

A second crate would repeat the parser, the lists of names, the rating of secrets and most findings, under other codes. Two
judgements of the same line could then drift apart. What is missing fits into the existing structure.

## What existed before the extension

Read in `src/supplicant.rs`, `src/names.rs`, `src/finding.rs` and the README. "Info only" means `HCA-SETTING-NOT-JUDGED`.

| Topic of the goal | Before |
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
`hostap_2_9`, `hostap_2_10`, `hostap_2_11` and `hostap_2_12` where stated. Paths are relative to
<https://git.w1.fi/cgit/hostap/>. agent-92 read the source again for every fact that the code uses. Facts marked "corrected" said
something else, or less, before.

1. **No `ssid`** (corrected). Such a block matches any access point only if that one announces neither WPA nor RSN. An access
   point with WPA never matches it, except during WPS or if `bssid` is set and equal (`wpa_supplicant/events.c`, the test of the
   SSID). The danger is therefore a block that accepts networks without WPA: `NONE`, but also `IEEE8021X`, and `OWE` without
   `owe_only=1`, which joins open networks too. With a WEP key the access point must announce encryption, so an open one does not
   match. `ieee80211w=2` in the block excludes networks without WPA; the global `pmf=2` does not, for blocks with `NONE` or
   `IEEE8021X` only. `NONE` together with a PSK, SAE or 802.1X method for WPA in one block excludes them too; the crate still
   judges such a block as open. `bssid=any`, `bssid=""` and an empty value mean "not set".
2. **`probe://`** never leads to a login: the certificate is refused on purpose after it was reported
   (`src/crypto/tls_openssl.c`). It is a setting that cannot work, not a login without a check. The same in 2.9 to 2.12.
3. **`hash://`** must be `hash://server/sha256/` and 64 hexadecimal digits. Anything else ends the TLS setup with an error (same
   file, the same in 2.9 to 2.12). Other TLS libraries were searched for these words, not read.
4. **`phase1` and `phase2`** are searched for words such as `tls_disable_tlsv1_0=0` at any position, not split into words
   (`src/eap_peer/eap_tls_common.c`). If the text has both `=1` and `=0` for a version of TLS, `=0` counts, since it is tested
   later. The same holds for `allow_unsafe_renegotiation`. `tls_allow_md5` and `tls_disable_time_checks` know only `=1`. For
   `phase2_auth` the order is 0, 1, 2 and the first match counts. A text may be in quotes, in quotes after `P` with escapes, or
   hexadecimal digits; the search sees the decoded text up to the first zero byte.
5. **TLS 1.0 and 1.1** (corrected). `=0` switches the version on against the policy of the system. Without the word the library
   decides; the text does not show it. TEAP switches both off unless the word is there. In addition, TLS 1.3 is off in PEAP, TTLS,
   FAST and TEAP unless `tls_disable_tlsv1_3=0` is there. So `tls_disable_tlsv1_2=1` alone leaves only the old versions.
6. **`tls_disable_time_checks=1`** accepts expired certificates. **`allow_unsafe_renegotiation=1`** (since 2.11) and
   **`tls_allow_md5=1`** (without effect in the code for OpenSSL) lower the protection of the tunnel. **`allow_canned_success=1`**
   accepts a success message without a login and is meant for cable (example file). It needs `eap_workaround`, which is on by
   default.
7. **`phase2_auth`** (inner login required; corrected) is 1 by default in 2.11 and 2.12. The word does not occur in 2.9 and 2.10.
   Only PEAP uses the value 0. The code of TTLS reads the word, but compares it only with 2, so 0 changes nothing there. This agrees
   with the ChangeLog of 2.11, which names PEAP only.
8. **`fast_provisioning`** (corrected) is a number read with `atoi` and used as a set of bits: the lowest bit allows a PAC from a
   server that was not authenticated, the next one authenticated provisioning. So every odd number is meant, not only 1 and 3. The
   first occurrence counts. TEAP had `teap_provisioning` with the same meaning in 2.9 to 2.11; it is gone in 2.12.
9. **Inner methods** (corrected and extended). Without `ca_cert2` and `ca_path2` the certificate of an inner EAP-TLS is not
   checked.
   - PEAP, FAST and TEAP read methods after `auth=` at the beginning or after a space, in the exact case. An unknown name or a
     method with a tunnel stops the login. `autheap=` means nothing to them.
   - TTLS reads one `auth=` with PAP, CHAP, MSCHAP or MSCHAPV2, or any number of `autheap=`. Another name, two `auth=`, or both
     words stop the login.
   - If nothing is chosen, all methods of the build are allowed, GTC among them; TLS only if `private_key2` is set. The server
     chooses. GTC and OTP send the configured password as it is.
   - TEAP answers a request for name and password in the tunnel, whatever `phase2` says (2.9 to the commit).
   - Without `eap`, all outer methods are allowed as well.
   - `anonymous_identity` replaces the name outside of the tunnel also if it is empty.
10. **`password=hash:`** needs exactly 32 hexadecimal digits (`wpa_supplicant/config.c`). It works for MSCHAPv2 and MSCHAP and is
    as useful to a thief as the password for these methods. Not used by the code and not checked again.
11. **`auto_interworking=1`** (corrected) selects networks from `cred` blocks if no `network` block matches (example file). It needs
    `interworking=1` and at least one `cred` block as well (`wpa_supplicant/events.c`). `ca_cert` of the `cred` block is handed over
    only if it is set (`wpa_supplicant/interworking.c`).
12. **Libraries.** 2.12 has the build option `CONFIG_TLS_ENGINE_TRUSTED_PATH`, off by default, which checks owner and mode of
    engine and module files. The text shows only a path, so a "writable place" can be recognised by its beginning only. The
    values are read as they are, without quotes. Every `load_dynamic_eap` line loads another file; the other three replace an
    earlier value.
13. **Defaults.** `proto` is WPA and RSN, `key_mgmt` is PSK and 802.1X, `pairwise` and `group` are CCMP and TKIP in 2.10, 2.11 and
    2.12; only CCMP in builds with `CONFIG_NO_TKIP` (`wpa_supplicant/config_ssid.h`). The removal of TKIP is a build option, not
    a default. WEP is off in default builds since 2.10 (ChangeLog).
14. **Higher `priority`** is tried first. Inside a group the program looks at security and signal (example file). The value is any
    whole number, 0 by default. A block with `disabled` other than 0 does not take part.

## Findings

Severities are the judgement of this repository, not taken from a standard. They follow the existing scale: High for "anybody can
read, join or pose as the network", Medium for a weak protection. All proposed severities were kept, except that
`HCA-PAC-UNAUTHENTICATED` was raised from Medium to High in the independent review. The severity depends on the code alone, so
two proposals became two codes each.

| Code | Severity | When |
|---|---|---|
| `HCA-SSID-ANY` | High | the block accepts a network without WPA (fact 1), no `ssid`, no `bssid`, `mode` 0. In addition to the finding about the encryption |
| `HCA-CA-UNUSABLE` | Medium | `ca_cert` is `probe://`, or `hash://` not in the form of fact 3; `ca_cert2` likewise with an inner TLS method. The login fails. The danger is that somebody repairs it by removing the check; the message says so |
| `HCA-TLS-OLD` | Medium | TLS 1.0 or 1.1 switched on in `phase1`, or in `phase2` with an inner TLS method; or only these left (fact 5) |
| `HCA-TLS-CHECK-WEAK` | Medium | one of the first three words of fact 6 |
| `HCA-CANNED-SUCCESS` | Medium | `allow_canned_success=1` with 802.1X |
| `HCA-INNER-AUTH-OFF` | Medium | `phase2_auth=0` for PEAP |
| `HCA-INNER-PLAINTEXT-UNVERIFIED` | High | inner PAP, GTC or OTP possible (fact 9), neither `ca_cert` nor `ca_path` |
| `HCA-INNER-PLAINTEXT` | Info | the same with one of them: the server sees the password |
| `HCA-INNER-CA-MISSING` | Medium | inner TLS method without `ca_cert2` and `ca_path2` |
| `HCA-PAC-UNAUTHENTICATED` | High | odd `fast_provisioning` with FAST, odd `teap_provisioning` with TEAP. A server that nobody checked can ask for the login in spite of `ca_cert`, as with `HCA-CA-MISSING` |
| `HCA-IDENTITY-CLEAR` | Info | tunnel method with `identity` but no `anonymous_identity` |
| `HCA-WEAK-PREFERRED` | Medium | a network with `NONE` or `IEEE8021X` has a higher `priority` than a protected one; disabled blocks and other modes do not count |
| `HCA-JOINS-BY-CREDENTIAL` | Low | `auto_interworking=1`, `interworking=1` and a `cred` block |
| `HCA-LIBRARY-PATH` | Info | `load_dynamic_eap`, engine and module paths |
| `HCA-LIBRARY-PATH-WRITABLE` | Medium | the same in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` or `/home`, with `..`, or relative with a `/`. The loader searches a name without `/` in its own directories, so that is Info |

A `phase2` that every allowed tunnel refuses gives the existing `HCA-VALUE-MALFORMED`. Words that are neither judged nor known as
harmless give the existing `HCA-SETTING-NOT-JUDGED`.

Comparison: `eap-policy` rates an exposed identity Low from a recorded login. Here it is Info, because a setting is not yet a
login and the name may be one that says nothing. `openwrt-config-audit` rates an open network of a client Medium, the existing
crate High; the extension keeps the existing value.

Left out:

- `HCA-SECRET-IN-TEXT` (Info, once per file), which was proposed here. It would be given for every correct configuration with a
  passphrase, and the README of the crate already says that the text contains the secrets.
- `ap_scan`, `bgscan`, `autoscan`, `mac_addr`, `preassoc_mac_addr` (privacy or driver matters, no reliable judgement);
  `sae_pwe` and `ocsp` at their defaults (hint without a clear defect).
- One finding that joins `update_config` and the control interface, since both single findings exist; `@abstract:` control
  sockets, which concern the global interface given on the command line.
- A finding for a login block without `eap`. The crate judges PEAP, TTLS and FAST then, but not that weak outer methods are
  allowed as well. This gap is older than the extension.
- `p2p_*` is not judged, but no longer silent: `HCA-SETTING-NOT-JUDGED` for the 36 real names, `HCA-KEY-UNKNOWN` for others.

## How it was done

- `FindingKind` and `Field` are `#[non_exhaustive]`, so new variants do not break callers. No signature changed.
- The bit sets were `u64` and `Field` had 52 variants; now there are 67. Both programs use the new type `FieldSet` with 128 bits. A
  constant checked at compile time makes sure that every listed setting has a bit.
- `HCA-WEAK-PREFERRED` needs one number from the first of the two passes: the lowest priority of a protected network.
- `phase1` and `phase2` with escapes or as hexadecimal digits are decoded byte by byte and judged like the others. What the program
  refuses gives `HCA-VALUE-MALFORMED`.
- `src/names.rs` lost the names that are judged. An earlier version of this file said that no test notices a name that is also a
  `Field`. That was wrong: a test in `src/field.rs` did so. It now looks in both directions, and other tests look for names that
  are twice in one list.
- Changed expectations of existing tests: see `reports/agent-92.md`.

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

`HCA-OPEN` and `HCA-SSID-ANY`.

## Acceptance cases of the extension

1. `key_mgmt=NONE` without `ssid` and `bssid` gives `HCA-SSID-ANY`; `key_mgmt=SAE` without `ssid` does not.
2. `ca_cert="probe://"` with `domain_match` gives `HCA-CA-UNUSABLE`.
3. `phase1="tls_disable_tlsv1_0=1 tls_disable_tlsv1_0=0"` gives `HCA-TLS-OLD`.
4. `phase2="auth=PAP"` in TTLS: High without `ca_cert`, Info with a CA and a name.
5. `fast_provisioning=2` gives no `HCA-PAC-UNAUTHENTICATED`, 1 and 3 do.
6. An open network with `priority=5` next to a protected one with `priority=1` gives one finding, in either order of the blocks.
7. No output contains text from the input, also for damaged values of `phase1`.

Tests for all seven are written in `tests/supplicant.rs`, `tests/supplicant_login.rs` and `tests/redaction.rs` of the crate.

## Validation status

NOT_RUN.
