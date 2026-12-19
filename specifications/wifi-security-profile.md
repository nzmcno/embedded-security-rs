# Specification: embedded-sec-wifi-security-profile

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE (policy/classification layer; existing parsers lack bounded, policy-driven findings) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-01 |

## Problem

A defensive Wi-Fi survey must answer "what security does this access point advertise, and is any of it deprecated or weak?" from data already received passively: the Capability Information field and the IE region of a Beacon / Probe Response. That requires parsing the RSN element (IEEE 802.11-2020 clause 9.4.2.24), the pre-RSN WPA vendor element (OUI 00-50-F2, type 1), and the Privacy capability bit; classifying the result into a familiar profile (Open, OWE, WEP, WPA, WPA2/WPA3 Personal/Enterprise, transition modes); and emitting findings against explicit caller policy — all without heap allocation on a microcontroller.

## Non-goals

- Key derivation, handshake processing, PMKID handling, password testing or any credential work (PMKIDs are counted, never stored).
- Association / authentication / frame transmission. Receive-only, supplied-data analysis.
- Verifying that the AP actually enforces what it advertises.
- RSNXE (SAE-H2E) interpretation, WPS, Hotspot 2.0, 802.11 FILS details beyond AKM naming.
- Depending on `embedded-sec-wifi-ie-analysis` (packages stay independent; a minimal private TLV walk is duplicated deliberately).

## Evidence of gap

Checked 2026-12-19 (crates.io API searches `ieee80211`, `libwifi`, `wifi rsn`, `802.11`, `information element wifi`; GitHub source inspection). Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | What is missing |
|---|---|---|---|---|---|---|
| ieee80211 | 0.5.9 | https://github.com/Frostie314159/ieee80211-rs (src/elements/rsn.rs) | MIT OR Apache-2.0 | yes | Typed RSNE parse/serialize, cipher and AKM enums, RSN capabilities bitfield, preset RSNEs | No profile classification, no weak-setting findings, no policy; MSRV 1.87 / edition 2024; no WPA1 vendor IE interpretation found in the inspected sources |
| libwifi | 0.5.0 | https://github.com/nukesor/libwifi | MIT OR Apache-2.0 | no (std) | `RsnInformation` / `WpaInformation` parsing into `Vec`s | Heap/std-only, no classification or findings |
| radiochron | 0.6.0 | https://github.com/sergii-ziborov/radiochron (src/wlan/analyze/security.rs, src/wlan/bss/parser.rs) | MIT OR Apache-2.0 | `no_std + alloc` | Aggregate "open / legacy security in range" finding over scan lists; RSN summary into `Vec<String>` | Requires alloc + serde_json; no TKIP/mixed/PMF/WPA3-transition/unknown-AKM findings; no caller policy; no bounded suite capacity |

Decision: CREATE, dependency-free.

## Public API (sketch)

```rust,ignore
pub const MAX_LISTED_SUITES: usize = 8;
pub struct SuiteSelector { pub oui: [u8; 3], pub suite_type: u8 }
#[non_exhaustive] pub enum CipherSuite { UseGroup, Wep40, Tkip, Ccmp128, Wep104, BipCmac128, GroupAddressedNotAllowed,
    Gcmp128, Gcmp256, Ccmp256, BipGmac128, BipGmac256, BipCmac256, Unknown(SuiteSelector) }
#[non_exhaustive] pub enum AkmSuite { Ieee8021x, Psk, FtIeee8021x, FtPsk, Ieee8021xSha256, PskSha256, Tdls, Sae, FtSae,
    ApPeerKey, SuiteB, SuiteB192, FtIeee8021xSha384, FilsSha256, FilsSha384, FtFilsSha256, FtFilsSha384, Owe,
    FtPskSha384, PskSha384, SaeExtKey, FtSaeExtKey, Unknown(SuiteSelector) }
pub struct SuiteList<T>;   // first MAX_LISTED_SUITES entries + declared count + set of every declared suite
pub struct RsnCapabilities(pub u16); // mfpr(), mfpc(), preauth(), ...
pub struct Rsne { pub version, pub group_data_cipher, pub pairwise_ciphers, pub akm_suites, pub capabilities,
    pub pmkid_count, pub group_management_cipher, pub trailing_len }
pub struct WpaIe { pub version, pub multicast_cipher, pub unicast_ciphers, pub akm_suites, pub capabilities, pub trailing_len }
pub fn parse_rsne(body: &[u8]) -> Result<Rsne, ParseError>;
pub fn parse_wpa_ie(vendor_body: &[u8]) -> Result<WpaIe, ParseError>;
#[non_exhaustive] pub enum SecurityProfile { Open, OpenOweTransition, Owe, WepImplied, Wpa1Personal, Wpa1Enterprise, Wpa1Other,
    Wpa2Personal, Wpa2Enterprise, Wpa3Personal, Wpa3PersonalTransition, Wpa3Enterprise, Wpa3EnterpriseTransition,
    Wpa3Enterprise192, RsnOther, Indeterminate }
pub fn classify(rsne: Option<&Rsne>, wpa: Option<&WpaIe>, privacy: bool, owe_transition: bool) -> SecurityProfile;
#[non_exhaustive] pub struct SecurityPolicy { /* Option<Severity> per finding kind */ }
pub fn assess<const N: usize>(capability_info: u16, ies: &[u8], policy: &SecurityPolicy) -> Assessment<N>;
```

## Input/output formats

- `parse_rsne`: RSNE body (after Element ID 48 and Length). Layout, all little-endian (clause 9.4.2.24): Version (2), Group Data Cipher Suite (4), Pairwise Cipher Suite Count (2), Pairwise list (4·m), AKM Suite Count (2), AKM list (4·n), RSN Capabilities (2), PMKID Count (2), PMKID List (16·s), Group Management Cipher Suite (4). Every field after Version is optional, but only by truncating at a field boundary.
- `parse_wpa_ie`: vendor element body starting with OUI 00-50-F2 and OUI type 1, then Version (2), Multicast cipher (4), Unicast count (2) + list, AKM count (2) + list, optional Capabilities (2). (Pre-RSN WPA layout; no IEEE clause — documented by the Wi-Fi Alliance WPA specification, paraphrased.)
- `assess`: Capability Information as a host `u16` (Privacy = bit 4, clause 9.4.1.4) and the IE region bytes.
- Output: `Assessment<N>` with profile, parsed elements, flags, bounded finding list and dropped-finding count.

## Invariants

- No panics on any input; checked arithmetic; every loop bounded by input length or `max_elements`.
- All declared suites are inspected for weak/unknown flags even when more than `MAX_LISTED_SUITES` are declared; only the first `MAX_LISTED_SUITES` are stored.
- Each finding kind is emitted at most once per assessment.
- Findings with policy severity `None` are suppressed.
- Absent RSNE fields take the defaults stated by clause 9.4.2.24 for classification (group/pairwise CCMP-128, AKM 00-0F-AC:1, capabilities 0).

## Resource limits

`MAX_LISTED_SUITES` = 8. `Rsne` and `WpaIe` are each roughly 100–140 bytes; `Assessment<N>` ≈ 300 bytes + N × finding size (estimates, not measured). Default `max_elements` = 256.

## Error model

`ParseError` (`#[non_exhaustive]`, Copy): `Truncated { field }`, `UnsupportedVersion { version }`, `NotWpaElement`. `assess` never fails: parse errors become `RsneMalformed` / `WpaMalformed` findings and the profile becomes `Indeterminate` when the RSNE is unusable.

## Dependencies / features

None. Features `alloc` (reserved), `std`. Dev: `proptest`.

## Licensing rationale

Independently authored from IEEE 802.11-2020 (clause 9.4.2.24 RSNE layout; cipher and AKM suite selector tables in 9.4.2.24.2/9.4.2.24.3; clause 9.4.1.4 Capability Information) and the Wi-Fi Alliance WPA3 Specification (transition-mode definitions), paraphrased only. AKM selectors 24/25 (SAE-EXT-KEY) come from later amendments/WPA3 revisions and are flagged for verification. MIT OR Apache-2.0.

## Threat model

Beacons are trivially spoofable: findings describe what is advertised, not ground truth. Parser input is adversarial (bounded parsing). PMKID values are never retained. Findings contain no SSIDs or addresses. Policy severities are opinions configurable by the caller.

## Synthetic examples

WPA2-Personal RSNE body (20 octets): `01 00 | 00 0F AC 04 | 01 00 | 00 0F AC 04 | 01 00 | 00 0F AC 02 | 0C 00` → CCMP-128 group/pairwise, PSK, caps 0x000C (MFPC=0) → `Wpa2Personal` + `PmfNotCapable`.
WPA3 transition: AKMs PSK + SAE, caps `80 00` (MFPC) → `Wpa3PersonalTransition` + `Wpa3TransitionPmfOptional`.

## Acceptance cases

Hand-derived RSNE vectors for WPA2-PSK, WPA3-SAE (PMF required), WPA3 transition, WPA3-Enterprise 192-bit, OWE; truncated at every boundary and mid-field; version 2; count larger than data; 9+ suites (overflow finding, weak suite beyond capacity still detected); WPA1 TKIP; WPA+RSN mixed; Privacy-only (WEP implied); open; open + OWE transition vendor element; MFPR without MFPC; unknown AKM; duplicate RSNE; policy suppression.

## Validation status

NOT_RUN.
