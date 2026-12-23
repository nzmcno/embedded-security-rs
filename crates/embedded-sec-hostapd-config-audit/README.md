# embedded-sec-hostapd-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Finds weak and unclear settings in your own `hostapd.conf` or `wpa_supplicant.conf`. You supply the text of the file. Every finding has a stable code, a severity, a line number and the number of the network. The crate opens no file, uses no radio and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Example

```rust
use embedded_sec_hostapd_config_audit::{audit_hostapd, FindingKind, Severity};

let text = b"interface=wlan0
ssid=example
wpa_passphrase=correct horse battery staple
";
let findings = audit_hostapd::<16>(text);

// A passphrase alone has no effect: `wpa=2` is missing.
assert_eq!(findings.contains(FindingKind::OpenDespiteSettings), Some(true));
assert_eq!(findings.highest_severity(), Some(Severity::High));
```

`examples/audit_config.rs` prints the findings of a longer text. Three of them, worked out by hand:

```text
[high] HCA-SECRET-EXAMPLE: line 6, network 1: wpa_passphrase: secret is a published example
[medium] HCA-TKIP-DEFAULT: line 4, network 1: no cipher is set, the default is TKIP
[high] HCA-OPEN: line 10, network 2: open network, no encryption
```

## API

- `audit_hostapd::<N>(text)` and `audit_wpa_supplicant::<N>(text)` return `Findings<N>`, at most `N` of them. The crate cannot tell which file a text is. The wrong function gives many `HCA-KEY-UNKNOWN` findings, and `HCA-OPEN` or `HCA-NO-NETWORKS`.
- `Findings::dropped` counts what did not fit. `highest_severity` includes it. `contains` returns `None` if the answer may be among the dropped ones.
- `Location::network` counts the networks: in `hostapd.conf` 1 is the part before the first `bss=`; in `wpa_supplicant.conf` it is the number of the `network` block.
- A missing setting is reported at the line where its network starts. The first network of `hostapd.conf` has no such line.

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## The secrets stay out

Passphrases, keys, PINs, passwords and SSIDs never appear in a finding, in `Debug`, in `Display` or in a panic message. The crate keeps no copy of them.

Some findings still tell something about a secret. `HCA-SECRET-EXAMPLE` and `HCA-AP-PIN-EXAMPLE` say that it is one of a few public values, and `HCA-SECRET-WEAK` that it is easy to guess. Keep such findings private until the secret is changed. `HCA-SECRET-WEAK` does not say which of its three rules applied.

The text that you pass in still contains the secrets. The crate does not erase it. Do not log it or pass it on a command line.

## Before you change anything

**If you reach the device only through this Wi-Fi, a wrong line locks you out.** hostapd and wpa_supplicant refuse the whole file because of one line that they do not accept, and then there is no Wi-Fi at all.

1. Have a second way in: cable, serial console, or a timer that restores the old file and restarts the program unless you cancel it.
2. Check what your build supports. `SAE`, `OWE`, `ocv` and others exist only in some builds and need support by the driver.
3. Change one thing at a time, and restart while the second way in works.

| Finding | Usual change | What can go wrong |
|---|---|---|
| `HCA-OPEN`, `HCA-OPEN-DESPITE-SETTINGS` | access point: `wpa=2`, `wpa_key_mgmt=WPA-PSK`, `rsn_pairwise=CCMP`, `wpa_passphrase=` | every client needs the passphrase; enter it there first |
| `HCA-TKIP-DEFAULT`, `HCA-TKIP`, `HCA-WPA1` | `wpa=2` and `rsn_pairwise=CCMP`, no TKIP in the other lists | devices that know only WPA1 or TKIP stay out |
| `HCA-PSK-ONLY` | `wpa_key_mgmt=WPA-PSK SAE` with `ieee80211w=1` | needs SAE in build and driver. This is transition mode, still a Low finding |
| `HCA-TRANSITION` | `wpa_key_mgmt=SAE` with `ieee80211w=2` | clients without WPA3 stay out; check first that all of them use SAE |
| `HCA-MFP-OFF` | `ieee80211w=1`; `2` only when all clients support it | with `2`, older clients stay out |
| `HCA-MFP-NOT-REQUIRED` | `ieee80211w=2` | clients, or for a client the access point, without this protection stay out; the driver must support it |
| `HCA-LEGACY-DEFAULT` (client) | `proto=RSN`, `pairwise=CCMP`, `group=CCMP` | the client no longer joins if the access point still uses TKIP, also for group traffic only. Change the access point first |
| `HCA-OWE-FALLBACK` (client) | `owe_only=1` | the client no longer joins if the access point is open |
| `HCA-SECRET-EXAMPLE`, `HCA-SECRET-WEAK` | a new random secret | all clients lose the connection until they have it. For a RADIUS secret, change both sides |
| `HCA-WPS`, `HCA-AP-PIN-…` | `wps_state=0`, remove `ap_pin` | devices without a keyboard can no longer be added by WPS |
| `HCA-CLIENTS-NOT-ISOLATED` | `ap_isolate=1` for guests | clients no longer reach each other, for example a printer, or this device if it is a client |
| `HCA-CA-MISSING` | `ca_cert` with the authority of the login server, then `domain_match` | a wrong certificate or name stops the login. Get both from the operator of the network, not from the network itself |

## Findings

The severities are this crate's own. High: strangers can read the traffic, join, or pose as the network, or a part of the text was not judged. Medium: a protection is weak, or the program refuses or misreads the line. Low: check that it is intended. Info: worth knowing.

### Both files

| Code | Severity | When |
|---|---|---|
| `HCA-UTF16` | High | the text starts with a UTF-16 byte order mark; nothing was judged |
| `HCA-BYTE-ORDER-MARK` | Medium | UTF-8 byte order mark, which spoils the first line |
| `HCA-CONTROL-CHAR` | Medium | control character other than a tab, also in comments |
| `HCA-LINE-TOO-LONG` | Medium | hostapd: more than 4095 bytes. wpa_supplicant: 1023, in a `network` block 1999, in other blocks 255 |
| `HCA-LINE-MALFORMED` | Medium | no `=`; in `hostapd.conf` also a comment that does not start in the first column |
| `HCA-KEY-SPACES` | Medium | white space around the name, as in `wpa = 2`; the setting has no effect |
| `HCA-KEY-UNKNOWN` | Low | the crate does not know the setting |
| `HCA-SETTING-NOT-JUDGED` | Info | the setting concerns security, but the crate does not judge it |
| `HCA-SETTING-REPEATED` | Medium | replaces an earlier value. The last one counts |
| `HCA-VALUE-MALFORMED` | Medium | the program refuses the value |
| `HCA-VALUE-RANGE` | Medium | number without a documented meaning |
| `HCA-VALUE-NOT-JUDGED` | Low | valid, but not judged, such as `DPP` |
| `HCA-OPEN` | High | no encryption |
| `HCA-OPEN-DESPITE-SETTINGS` | High | the same, but other settings suggest a protected network |
| `HCA-DOT1X-WITHOUT-WPA` | High | `ieee8021x=1` without `wpa`; `key_mgmt=IEEE8021X` |
| `HCA-WEP` | High | WEP key in use |
| `HCA-WEP-WITH-WPA` | Medium | WEP key in a WPA network |
| `HCA-WPA1`, `HCA-TKIP` | Medium | allowed by a setting |
| `HCA-PSK-ONLY` | Low | WPA2 passphrase without SAE. A recorded login allows guessing offline, so a long random passphrase matters |
| `HCA-TRANSITION` | Low | `WPA-PSK` and `SAE` together |
| `HCA-OWE-UNAUTHENTICATED` | Low | OWE encrypts, but anybody can join or pose as the network |
| `HCA-MFP-OFF` | Low | `ieee80211w` is 0 or missing |
| `HCA-MFP-NOT-REQUIRED` | Low | only SAE or OWE, but `ieee80211w` is not 2. WPA3 and OWE require it |
| `HCA-SECRET-EXAMPLE` | High | one of 14 published examples in any letter case, or one of 3 published keys |
| `HCA-SECRET-WEAK` | Medium | shorter than 12 characters, or only digits and shorter than 20, or fewer than 5 different characters |
| `HCA-SECRET-NOT-JUDGED` | Info | in another file, from RADIUS, from `ext:`, or written as hexadecimal digits or with escapes |
| `HCA-SECRET-MISSING` | Medium | a key management method has no secret. SAE cannot use a computed key of 64 digits |
| `HCA-CONTROL-GROUP` | Low | a group other than root controls the program. Its members can read the passphrase in some cases |
| `HCA-CONTROL-UDP` | Medium | control interface over UDP |

### Only `hostapd.conf`

| Code | Severity | When |
|---|---|---|
| `HCA-CARRIAGE-RETURN` | Medium, once | Windows line ends |
| `HCA-NUMBER-UNCLEAR` | Medium | not a plain number. `wpa=yes` is 0, so the network is open |
| `HCA-SSID-QUOTES` | Low | quotes become a part of the SSID |
| `HCA-TKIP-DEFAULT` | Medium | neither `rsn_pairwise` nor `wpa_pairwise`. The default is TKIP, also for `wpa=2` |
| `HCA-MFP-OPTIONAL` | Info | `ieee80211w=1` |
| `HCA-EAP-WITHOUT-IEEE8021X` | Medium | `WPA-EAP` without `ieee8021x=1`; logins fail |
| `HCA-6GHZ-REFUSED` | Medium | `op_class` 131 to 137 needs `wpa=2`, `ieee80211w=2`, no TKIP, also not in `group_cipher`, and no `WPA-PSK` |
| `HCA-NOT-WIFI` | Info | `driver` is for cable or absent hardware. Only single lines were judged |
| `HCA-WPS` | Medium | `wps_state` is 1 or 2 |
| `HCA-WPS-LABEL` | Low | `config_methods` contains `label` |
| `HCA-AP-PIN-EXAMPLE` | High | `ap_pin` is the published example, WPS is on, setup is not locked |
| `HCA-AP-PIN-STATIC` | Medium | the same with another PIN. hostapd slows down guessing and turns the PIN off after 10 failures in a row, but a PIN that is known stays valid |
| `HCA-AP-PIN-LOCKED` | Low | `ap_pin` with `ap_setup_locked` |
| `HCA-CLIENTS-NOT-ISOLATED` | Info | `ap_isolate` is 0 or missing |

### Only `wpa_supplicant.conf`

| Code | Severity | When |
|---|---|---|
| `HCA-NO-NETWORKS` | Low | no `network` block |
| `HCA-BLOCK-UNCLEAR` | High | `network = {` or similar. Contents not judged |
| `HCA-BLOCK-NOT-CLOSED` | Medium | the text or the next block starts before `}` |
| `HCA-BLOCK-NOT-JUDGED` | Low | `cred` or `identity` block |
| `HCA-LEGACY-DEFAULT` | Medium | `proto`, `pairwise` or `group` is missing. The defaults accept WPA1 or TKIP |
| `HCA-OWE-FALLBACK` | Medium | OWE without `owe_only=1` |
| `HCA-PASSPHRASE-IN-COMMENT` | Low | `#psk="…"` as `wpa_passphrase` writes it. The passphrase is rated too |
| `HCA-UPDATE-CONFIG` | Info | the program may rewrite the file |
| `HCA-NOT-STATION` | Info | `mode` is not 0 (access point, mesh and others) |
| `HCA-CA-MISSING` | High | a method with certificates, but neither `ca_cert` nor `ca_path` |
| `HCA-SERVER-NAME-MISSING` | Medium | none of `domain_match`, `domain_suffix_match`, `subject_match`, `altsubject_match`, `check_cert_subject`. Not needed with `ca_cert="hash://server/…"` |
| `HCA-EAP-METHOD-WEAK` | High | MD5, MSCHAPV2, LEAP, OTP or GTC as the outer method: no certificate protects the login |

A WPA3-only access point with `rsn_pairwise=CCMP`, `ieee80211w=2`, `ap_isolate=1` and a long password gives no finding, nor does a client block with SAE and `ieee80211w=2`. **No finding does not mean secure.**

## Limitations

The rules follow the source of hostap at commit `6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5` (2.13-devel, 2026-12-23). Nothing was compared with a running program. Your version and build may differ:

- **Build options decide which settings exist.** The crate knows the settings of all options except the testing ones. It does not report that your build refuses `SAE`, WEP, WPS or another optional setting.
- **Defaults depend on the build.** With `CONFIG_NO_TKIP`, TKIP is neither a default nor accepted. `HCA-TKIP-DEFAULT` and `HCA-LEGACY-DEFAULT` then do not apply. An explicit CCMP is right in both cases.
- Newer or patched versions, such as those of router vendors, have settings that the crate reports as unknown.
- OpenWrt writes `hostapd.conf` itself from `/etc/config/wireless`. Audit the generated file, and make changes in the original.

Where the crate reads a text differently:

| Case | Program | This crate |
|---|---|---|
| A line that is refused | refuses the whole file, unless built to ignore errors | reports it and goes on, as if the line had no valid value |
| Combinations that hostapd refuses, such as WEP with WPA or `ocv` with `ieee80211w=0` | refuses the file | reports some of them; the others are judged as if they were accepted |
| Carriage return in `hostapd.conf` | becomes a part of the value | one finding, then removed |
| UTF-8 byte order mark | becomes a part of the first line | one finding, then skipped |
| Line number after an over-long line in `hostapd.conf` | counts each piece of 4095 bytes | counts lines of the text |
| `network={` inside a block that is not closed | error inside this block | starts a new block |
| `network = {` | unknown setting; the lines after it are read as global settings | contents skipped until `}` |
| NUL byte at the start of a line in `wpa_supplicant.conf` | also skips the next line | skips this line only |
| `ca_cert=""` and other empty texts | an empty name | like a missing setting |
| Empty `sae_password=` | documented to clear the list; the code read adds an empty password | reported as weak |
| `\|pk=` in `sae_password` | an option only in builds with SAE-PK | always the end of the password |
| Options of `sae_password` in an unusual order, such as `\|id=` before `\|mac=` | some of them become a part of the password | the password ends at the first option |
| Passphrase in quotes in `hostapd.conf` | the quotes belong to it | rated without them |
| WPS with a hidden SSID, WEP, or WPA without CCMP | hostapd turns WPS off | WPS findings are still made |

Not judged:

- **Whether a passphrase is good.** Only three simple rules and a short list of examples apply. Two networks with the same passphrase, or one that contains the SSID, are not noticed.
- MAC address filters (`macaddr_acl`) and hidden SSIDs. They do not protect a network: addresses and names can be recorded and copied.
- `auth_algs`, `sae_pwe`, `sae_require_mfp`, `beacon_prot`, `transition_disable`, `owe_transition_*` and the group settings of SAE and OWE. They are accepted without a finding, except `sae_groups`.
- Files that the text names, included certificates, and who may read the configuration file. It contains secrets and should be readable for root only.
- The inner login method (`phase2`), TLS options (`phase1`), the integrated EAP and RADIUS server, FILS, FT keys, DPP, MACsec, `security_profiles` and `rsn_override_*`: `HCA-SETTING-NOT-JUDGED`. EAP passwords in `password` are not rated and give no finding.
- Misspelled names that begin like a group of radio or service settings: `acs_`, `afc_`, `airtime_`, `eht_`, `he_`, `hs20`, `reg_`, `tx_queue_`, `vht_`, `wme_ac_` and `wmm_ac_` in `hostapd.conf`; `p2p_`, `tx_queue_` and `wmm_ac_` in `wpa_supplicant.conf`. The crate knows only the beginning and gives no finding.
- `bridge_hairpin`, `per_sta_vif` and the rules of the bridge. With them clients may reach each other in spite of `ap_isolate=1`.
- Refused values of settings without influence on the judgement, such as `channel`.
- A missing passphrase or SAE password if a PSK file or RADIUS is configured; for a client, a passphrase that is entered at run time or a `psk_list` (`HCA-SECRET-MISSING` is reported).
- EAP-FAST with a PAC and without `ca_cert` gives `HCA-CA-MISSING`, although the PAC can authenticate the server.
- `disabled=1`: the network is judged like the others.
- `blob-base64-…` blocks are skipped without a finding. They hold certificates and keys.
- The band is known only from `op_class`, not from `channel` or `hw_mode`.

## Resource use (estimates, not measurements)

About 12 bytes per finding, so `Findings<32>` needs about 400 bytes on a 32-bit target, and about 300 bytes of stack besides. The names of settings take 12 KB of flash. No heap, no recursion. Work is linear in the text; each unknown name is compared with a few hundred known ones. The text of `wpa_supplicant.conf` is read twice.

## Reused and new

Reused: nothing at run time. The behaviour of the two parsers was read in hostap (BSD-3-Clause) and described anew; no code or text was copied. New: the rules, the ratings and the redaction. `wireguard-config-audit` in this repository was the model for the structure. `shuli-ap`, `wifi-ctrl`, `lanfold` and `wifi-station` were examined and do not judge a configuration; see `specifications/hostapd-config-audit.md`.

## License

MIT OR Apache-2.0, at your option. See `THIRD_PARTY_NOTICES.md`.
