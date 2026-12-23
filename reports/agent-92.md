# Report agent-92: extension of `audit_wpa_supplicant`

Date: 2026-12-23. Phase: authoring only. **Nothing was compiled, run or tested.** No repository script and no state-changing git
command was used. Written: `crates/embedded-sec-hostapd-config-audit/`, both specifications, both task files, this file. The
shell was used for reading, downloads and text searches. Files were changed with the write and edit tools only.

**Nobody has reviewed this extension independently.** The review by reviewer-59 is older.

## Sources and licence

hostap, BSD licence without the advertising clause (`COPYING` read first): commit
`6eb51e8f189b661bb0aeea3c9674ca457d8ca2b5` and parts of the tags 2.9, 2.10, 2.11 and 2.12. Facts only; no code, comment or example
was copied. Requests used the client name `crate-research/1.0`.

## New codes

| Severity | Codes |
|---|---|
| High | `HCA-SSID-ANY`, `HCA-INNER-PLAINTEXT-UNVERIFIED` |
| Medium | `HCA-WEAK-PREFERRED`, `HCA-LIBRARY-PATH-WRITABLE`, `HCA-CA-UNUSABLE`, `HCA-INNER-CA-MISSING`, `HCA-TLS-OLD`, `HCA-TLS-CHECK-WEAK`, `HCA-CANNED-SUCCESS`, `HCA-INNER-AUTH-OFF`, `HCA-PAC-UNAUTHENTICATED` |
| Low | `HCA-JOINS-BY-CREDENTIAL` |
| Info | `HCA-LIBRARY-PATH`, `HCA-INNER-PLAINTEXT`, `HCA-IDENTITY-CLEAR` |

All severities are those of the specification. `HCA-SECRET-IN-TEXT` is left out, as the coordinator decided.

## Corrections of the specification

| Fact | Correction |
|---|---|
| 1 | Not only `NONE`: also `IEEE8021X`, and `OWE` without `owe_only=1`, join networks without WPA if there is no name. With a WEP key an open network does not match |
| 5 | TLS 1.3 is off in tunnels by default, so `tls_disable_tlsv1_2=1` alone leaves only old versions |
| 7 | `phase2_auth=0` changes something for PEAP only, not for TTLS |
| 8 | The number is a set of bits: every odd one is meant. TEAP had the same word up to 2.11 |
| 9 | How PEAP, FAST, TEAP and TTLS choose inner methods; without a choice GTC is allowed; TEAP can always ask for the password |
| 11 | `interworking=1` is needed as well |
| Tests | A test for names that are judged and listed did exist |

## Changed expectations of existing tests

| Test | Before | Now |
|---|---|---|
| fixture `EAP_CLIENT` | 13 lines | two more, `phase2` and `anonymous_identity`, so that it still has no finding |
| `verification_of_the_server`, `hash://server/sha256/00` | nothing | `CA-UNUSABLE(ca_cert) 11:1` |
| `open_and_wep`, two cases | open network | also `SSID-ANY 1:1` |
| `blocks`, two cases | open network | also `SSID-ANY 1:1` |
| `every_network_is_judged_by_itself` | `OPEN 8:2` | also `SSID-ANY 7:2` |
| `global_settings`, `load_dynamic_eap` | `SETTING-NOT-JUDGED` | `LIBRARY-PATH(load_dynamic_eap)` |
| `settings_of_a_network`, `phase2` with SAE | `SETTING-NOT-JUDGED` | nothing, because it has no effect |
| unit test `forms_of_text` | old name of a variant | `Text::Encoded`; `P""` counts as empty |

No expectation in `tests/hostapd.rs` changed. In `src/hostapd.rs` only the type of the set of seen settings changed.

## Tests

37 unit tests, 52 integration tests (6 of them property tests), 1 example in the documentation, 1 fuzz target (unchanged).

## Self-review

All changed source and tests were read again for types, borrows, exhaustive matches, unused items and Rust 1.81. The expected
values of the new tests were traced by hand. A text search found each code in the README and in a test.

## Not checked

- Compilation, tests, lints, sizes. The resource numbers in the README are estimates.
- TLS libraries other than OpenSSL beyond a search for single words. Patched versions of distributions.
- The default of the system for TLS 1.0 and 1.1.
- Fact 10 (`password=hash:`), which the code does not use.
- A comparison with a running wpa_supplicant.

## Open points

- A login block without `eap` allows weak outer methods too and gives no finding. This is older than the extension.
- 2.9 to 2.11 know the method `WFA-UNAUTH-TLS`; the crate reports it as malformed. Also older.
- `bssid_accept`, `ieee80211w=2` in an open block, and `imsi_privacy_cert` are not considered. The first two are in the README.
