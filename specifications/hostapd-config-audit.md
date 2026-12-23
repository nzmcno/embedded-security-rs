# Specification: embedded-sec-hostapd-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review only; specification written before the code) |
| Validation | NOT_RUN |
| Owner | agent-57 |

## Problem

The Wi-Fi security of an embedded Linux gateway is decided by a few lines in
`hostapd.conf` or `wpa_supplicant.conf`. The programs accept weak settings without a
warning, and some defaults are weak: with `wpa=2` and no cipher, hostapd uses TKIP; without
`wpa`, a passphrase has no effect and the network is open; without `ca_cert`,
wpa_supplicant does not verify the login server.

Input: the text of one file, as bytes, supplied by its owner. Output: typed findings with
stable codes, severity, line number and number of the network.

## Non-goals

- Radio, file access, control of hostapd, writing or repairing configurations.
- Files that the configuration names: PSK and password files, EAP users, certificates.
- The RADIUS server. For a client, the inner EAP method is judged since the extension in
  `specifications/wpa-supplicant-config-audit.md`.
- Estimating how long a guess takes, or testing a passphrase against more than a short
  list of published examples.
- Returning, printing, hashing or measuring a secret.

## Evidence of gap

Checked 2026-12-23. Queries to the crates.io API: `hostapd`, `wpa_supplicant`, `shuli-ap`,
`wifi-ctrl`, `lanfold`, `wifi config audit`, `hostapd config`, `wifi security`, `hostapd
parser`, `wpa_supplicant parser`, `wifi lint`, `openwrt config`, `uci config`, `access point
config`. Nothing was built. Negative search results are not proof of absence.

| Crate | Version, licence (Cargo.toml) | What it does | Missing |
|---|---|---|---|
| [shuli-ap](https://crates.io/crates/shuli-ap) | 0.5.0, Apache-2.0 | Access point library in place of hostapd, with its own typed settings | Does not read `hostapd.conf`; checks validity for its own use, does not judge; needs `std` |
| [wifi-ctrl](https://crates.io/crates/wifi-ctrl) | 0.3.0, Apache-2.0 | Talks to a running hostapd or wpa_supplicant | No configuration file, no judgement; tokio |
| [lanfold](https://crates.io/crates/lanfold) | 0.0.1, MIT OR Apache-2.0 | Plan for a web panel; the published crate has 5 lines of code, `lanfold-platform` detects services | No configuration file |
| [wifi-station](https://crates.io/crates/wifi-station) | 0.10.1, MIT OR Apache-2.0 | Writes a `wpa_supplicant.conf`; reads back SSID and whether the line is `key_mgmt=SAE` | No judgement; tokio |
| [ucifer](https://crates.io/crates/ucifer), [uci_rs](https://crates.io/crates/uci_rs) | seen in the search only | OpenWrt UCI files, from which OpenWrt generates `hostapd.conf` | Another format |

In this repository `wifi-security-profile` judges what an access point *sends* and
`eap-policy` judges a login *exchange*. Neither sees a passphrase, WPS PIN, a missing
`ca_cert` or the access to the control interface. `wireguard-config-audit` is the model for
structure and redaction. There is no dependency on any of them.

Gap: no crate found reports weak settings in these two files.

## Public API (sketch)

```rust
pub fn audit_hostapd<const N: usize>(text: &[u8]) -> Findings<N>;
pub fn audit_wpa_supplicant<const N: usize>(text: &[u8]) -> Findings<N>;

pub struct Finding { pub kind: FindingKind, pub location: Location }
pub enum FindingKind { Open, Tkip, SecretWeak(Field), /* ... */ }
pub enum Severity { Info, Low, Medium, High }
```

`FindingKind` alone decides code and severity.

## Input/output formats

- hostapd.conf: `key=value` from the first byte of the line, no spaces around the key, `#`
  only in the first column, `bss=` starts another network.
- wpa_supplicant.conf: indentation and `#` comments outside quotes are allowed;
  `network={` ... `}` blocks, `cred={`, `identity={`, `blob-base64-NAME={`.
- Both are read as `hostapd/config_file.c`, `src/utils/config.c`,
  `wpa_supplicant/config_file.c` and `wpa_supplicant/config.c` read them, at hostap commit
  `6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5` (2.13-devel). The README lists the differences.

## Invariants

- No panic, no allocation, no recursion. Work is linear in the text.
- No result contains text from the input, nor the length of a secret.
- Every line gives a finding, is a known setting without influence on the judgement, or is a
  comment. An unknown setting gives a finding, unless its name begins like a listed group
  of radio or service settings (`he_*`, `tx_queue_*` and others; see the README). A login
  setting that has no effect, such as `phase1` without 802.1X, gives none.
- A value that cannot be read is never replaced by a default in silence.
- Findings beyond the capacity are counted and still raise the highest severity.

## Resource limits

One network is held at a time, so the number of networks is not limited. The only capacity
is the number of findings.

## Error model

No errors. Whatever cannot be judged is a finding.

## Dependencies / features

None at run time. `alloc` and `std` are reserved.

## Licensing rationale

hostap is BSD-3-Clause. Its behaviour was read and described anew; no code or text was
copied. Names of settings and the published example passphrases are facts.

## Threat model

The text is untrusted for memory safety and honest otherwise: the owner audits an own file.
Somebody who can write the file can also hide a weakness from the audit, for example in a
file that it names.

## Synthetic examples

```text
interface=wlan0
ssid=example
wpa_passphrase=correct horse battery staple
```

`wpa` is missing, so the network is open: `HCA-OPEN-DESPITE-SETTINGS`, High.

## Acceptance cases

1. A WPA3-only network with CCMP, required management frame protection, a long password and
   `ap_isolate=1` gives no finding.
2. `wpa=2` without a cipher reports TKIP; `rsn_pairwise=CCMP` removes the finding.
3. ` wpa=2`, `wpa = 2`, `WPA=2` and `wpa=yes` do not count as WPA2, and each gives a finding
   of its own in addition to the open network.
4. Two `bss=` sections are judged by themselves; a setting of the first one does not carry
   over.
5. Repeated settings: the last value counts, with a finding.
6. A login network without `ca_cert`, and one with `ca_cert=NULL`, are High.
7. The output contains no part of any secret or SSID, also for damaged input.

Further cases for `wpa_supplicant.conf` are in `specifications/wpa-supplicant-config-audit.md`.

## Validation status

NOT_RUN.
