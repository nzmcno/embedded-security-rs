# reviewer-90 — hostapd-config-audit, extension of `audit_wpa_supplicant`

Date: 2026-12-23. Scope: commit `ad09fd2` by agent-92 only. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests,
examples or repository scripts were run; no state-changing git commands. The compile statement is an **estimate**.

| Package | Compile errors | Behaviour fixed | Severities changed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-hostapd-config-audit | 0 found | 2 | 1 | high, about 90 % |

Tests after the review, counted by text search: 38 unit, 52 integration (6 of them property tests), 1 documentation example,
1 fuzz target. None was run.

## Source used for comparison

hostap (BSD-3-Clause), commit `6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5` and the tags `hostap_2_9` to `hostap_2_12`, 21 files
each, read for facts only. Nothing was copied. The commit was read; the tags were mostly searched for the same words and
conditions.

## Fixed

| Place | Before | Now |
|---|---|---|
| `src/finding.rs`, `HCA-PAC-UNAUTHENTICATED` | Medium | High. With an odd `fast_provisioning` a server that nobody checked gets the MSCHAPv2 exchange in spite of `ca_cert`. That is the exposure of `HCA-CA-MISSING` (High). One pair added to the test of the order |
| `src/eap.rs`, `has_only` | `peapver=0,crypto_binding=0` was silent about the second word | `HCA-SETTING-NOT-JUDGED`. Two cases added |
| `src/names.rs` | `osu_dir` (2.9 to 2.11) and `ca_cert2_id`, `cert2_id`, `engine2_id`, `key2_id` (2.9) gave `HCA-KEY-UNKNOWN` | known names. One test added |
| README, repair table | no row for `HCA-SERVER-NAME-MISSING` | `domain_match`, with a warning about a top domain in `domain_suffix_match` |
| README, repair table | devices without a clock: the problem was named, not the safe way | set the time before the login; keep `ca_cert` and the name check |
| README, repair table | `fast_provisioning=2` alone | together with `ca_cert` and `domain_match` |
| README, limitations | nothing about public authorities, weak name checks, missing inner names, `NONE` next to a WPA method | added |
| `docs/validation.md` | "Nobody else has reviewed them" | corrected, new section |
| `specifications/wpa-supplicant-config-audit.md` | severity, status, fact 1 without the mixed `key_mgmt` | corrected |

The severity is my judgement. In builds whose TLS library has no anonymous cipher suites, a stranger may not be able to use it;
the text of the file does not show that.

## Checked without error

| Topic | Result |
|---|---|
| Compile check for Rust 1.81 | `eap.rs`, `Decoded`, `FieldSet` with its constant assertion, `read_phase`, moves next to match guards, `Text::decoded`, changed tests. No unused item seen |
| Words of `phase1` and `phase2` | any position, `=0` next to `=1`, TLS 1.3 off in tunnels, `phase2_auth` (PEAP only for 0), `fast_provisioning` as a number, exact case |
| Inner methods | PEAP, FAST and TEAP (`auth=`), TTLS (one `auth=` or several `autheap=`), wrong and mixed words, default without a choice |
| `ca_cert` | `probe://` is always refused. `hash://` accepts one certificate only, also without a name, and does not check the chain. `ca_path` alone verifies. An empty value counts as missing |
| `HCA-SSID-ANY` | the condition in `events.c` is the same in all tags. OWE counts only without `owe_only=1`. WPA-only blocks and WEP blocks stay without it |
| `HCA-WEAK-PREFERRED` | equal and negative priority, disabled blocks, other modes, blocks that are not closed. The first walk does not depend on the output |
| `HCA-CA-UNUSABLE` | the message and the README warn against removing the line |
| Verified or not for inner passwords | all combinations of `ca_cert`, `ca_path`, `probe://`, `hash://` and refused values |
| Empty `anonymous_identity` | sent in place of `identity` in all tags |
| `auto_interworking` | needs `interworking` |
| Names | all network and global names of the four tags and the commit, except testing options; 36 `p2p_*` names, none missing, none invented |
| Redaction | no text and no length in a finding; `Debug` of internal types is not reachable from outside |
| Time | linear in the text times a fixed number of words; lines in blocks are at most 1999 bytes |
| Expected values | nearly all cases of the new and changed tests in `supplicant.rs` and `supplicant_login.rs`, clearly more than 25, with order; both new property tests |
| `audit_hostapd` | only the bit set was replaced by an equivalent type; lists, rules and severities of the access point are unchanged |

## Open

| Issue | Effect |
|---|---|
| Value of a name check is not judged | `domain_suffix_match="org"` with a public authority is silent. Now in the README. A rule for names without a dot would be possible |
| Names of the inner server | `ca_cert2` without `domain_match2` or similar is silent. In the README |
| `engine` with `ca_cert_id` | `ca_cert`, also `hash://`, has no effect. Only `HCA-SETTING-NOT-JUDGED` for `ca_cert_id` |
| Login block without `eap` | weak outer methods are possible, no finding about it (known before, in the README) |
| `NONE` with a WPA method, `ieee80211w=2` in an open block, `bssid_accept` without `ssid` | too strict: such blocks do not join any open network, but count as open. In the README |
| `ssid` in hexadecimal digits, over-long, with a zero byte | the length is counted up to the zero byte, so the refused line is not noticed |

## Not checked

- Nothing was compiled or compared with a running program.
- hostap code for TLS libraries other than OpenSSL; changed versions of router vendors.
- The older part of the crate, `tests/hostapd.rs` and `src/hostapd.rs` outside of the commit.
- The research on other crates in the specification.
- Sizes and run time.
