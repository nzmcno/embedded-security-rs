# Design

## Problem

From passively received, caller-supplied Beacon / Probe Response data, determine the advertised security profile of an AP and report deprecated or weak settings under explicit policy, on a microcontroller without heap.

## Non-goals

Key derivation, handshakes, PMKID use, password testing, association, transmission, enforcement verification, RSNXE/WPS/Hotspot 2.0.

## Evidence of gap (links, date checked)

Checked 2026-12-19; full table in `../../specifications/wifi-security-profile.md`.

- `ieee80211` 0.5.9 — https://github.com/Frostie314159/ieee80211-rs (src/elements/rsn.rs) — typed RSNE, no classification/findings, MSRV 1.87.
- `libwifi` 0.5.0 — https://github.com/nukesor/libwifi — std/heap RSN and WPA info.
- `radiochron` 0.6.0 — https://github.com/sergii-ziborov/radiochron (src/wlan/analyze/security.rs) — alloc-based aggregate open/legacy finding, no PMF/TKIP/transition/unknown-AKM findings or caller policy.

Negative search results are not proof of absence.

## Public API

1. Parsing (data layer): `parse_rsne`, `parse_wpa_ie`, `is_wpa_vendor_body` → `Rsne`, `WpaIe`, `RsnCapabilities`, `SuiteList<T>`, `CipherSet`, `AkmSet`, `CipherSuite`, `AkmSuite`, `SuiteSelector`, `ParseError`, `Field`.
2. Classification: `classify` → `SecurityProfile`.
3. Policy (analysis layer): `SecurityPolicy` → `assess::<N>` → `Assessment<N>` with `Finding { kind, severity }`.

No traits. Generic `SuiteList<T>` holds both cipher and AKM lists; set membership lives in separate typed bit sets so that suites beyond the list capacity still influence findings.

## Input/output formats

- RSNE body per IEEE 802.11-2020 clause 9.4.2.24 (little-endian; optional trailing fields only at field boundaries; defaults: CCMP-128 group/pairwise, AKM 00-0F-AC:1, capabilities 0).
- WPA vendor body: 00-50-F2 type 1, then the RSNE-like prefix (Version, multicast, unicast list, AKM list, capabilities).
- OWE Transition Mode: vendor body starting 50-6F-9A type 0x1C (prefix match only).
- Capability Information: host `u16`; Privacy = bit 4 (clause 9.4.1.4).

## Invariants

- No panic on any input; all reads via `split_first`, `split_first_chunk`, `split_at_checked`, `get`; checked multiplication for list lengths.
- A suite list's total length is checked against the remaining body before the loop, so a huge count fails immediately.
- Every declared suite is mapped into the set; only `MAX_LISTED_SUITES` (8) are stored.
- `assess` emits each distinct `FindingKind` value at most once; suppressed kinds (`None` severity) are neither stored nor counted.
- `finding_count == findings().len() + dropped()` (until saturation at `u16::MAX`, unreachable in practice: fewer than 30 distinct kinds exist).
- The first RSN / WPA element is used; repeats raise `DuplicateElement`.

## Resource limits (estimates)

- `SuiteList<CipherSuite>`: 8 × `Option<CipherSuite>` (≈ 6 bytes) + 3 ≈ 52 bytes; `Rsne` ≈ 140 bytes; `WpaIe` ≈ 130 bytes; `Assessment<8>` ≈ 400 bytes. Estimates only.
- IE walk: at most `max_elements` iterations (default 256). RSNE parse: at most `len/4` selector reads.

## Error model

`ParseError` (`Truncated { field }`, `UnsupportedVersion { version }`, `NotWpaElement`) from the parsers; `assess` never fails and converts parse errors into `MalformedElement` findings, setting the profile to `Indeterminate` when the RSNE (or, without RSNE, the WPA element) is unusable.

## Dependencies and features

None at runtime. `alloc`/`std` features for skeleton conformity. Dev: `proptest`. Fuzz: `libfuzzer-sys` in a separate `fuzz/` package.

## Threat model

- Spoofed beacons: findings are explicitly "as advertised"; no trust decisions are automated.
- Adversarial bytes: bounded, panic-free parsing; fuzz targets for `parse_rsne`, `parse_wpa_ie` and `assess`.
- Privacy: no SSIDs/BSSIDs/PMKIDs retained; `Debug` of parsed structures exposes only suite selectors and counts.
- Policy misuse: severities are caller-configurable opinions; defaults are documented as such.

## AKM suite types 21–23 (follow-up followup-01, checked 2026-12-19)

The IEEE 802.11-2024 text (AKM suite selector table, clause 9.4.2.24.3)
was not available. Classification uses these public sources (consulted,
not copied):

- hostapd `src/common/wpa_common.h` (BSD), read from the GitHub mirror
  https://github.com/greearb/hostap-ct/blob/master/src/common/wpa_common.h
  (fork of `git://w1.fi/srv/git/hostap.git`; the w1.fi web view refused
  automated access): selector 00-0F-AC:21 is `RSN_AUTH_KEY_MGMT_PASN`, 22 is
  `RSN_AUTH_KEY_MGMT_FT_802_1X_SHA384`, 23 is `RSN_AUTH_KEY_MGMT_802_1X_SHA384`,
  24/25 SAE-EXT-KEY / FT-SAE-EXT-KEY. The same header names type 13
  `RSN_AUTH_KEY_MGMT_FT_802_1X_SUITE_B_192`.
- hostapd `src/common/defs.h` (same mirror): `wpa_key_mgmt_wpa_ieee8021x()`
  includes FT-802.1X-SHA384 and 802.1X-SHA384, so 22 and 23 are 802.1X
  (enterprise) AKMs; PASN is not in that set.
- hostap mailing list, "[PATCH 1/2] 802.1X: Add support for AKM 23"
  (https://lists.infradead.org/pipermail/hostap/2023-November/041864.html):
  AKM 23 is authentication over IEEE 802.1X with a SHA-384 key derivation.
- Wireshark `epan/dissectors/packet-ieee80211.c`
  (https://github.com/wireshark/wireshark), `ieee80211_rsn_keymgmt_vals`:
  21 = PASN (22/23 not listed there).
- Linux `include/linux/ieee80211.h`
  (https://github.com/torvalds/linux/blob/master/include/linux/ieee80211.h)
  defines `WLAN_AKM_SUITE_*` only up to 20 and names type 13
  `WLAN_AKM_SUITE_FT_8021X_SHA384`; it gives no evidence for 21–23.

Result: 21 → `AkmSuite::Pasn` (no family; an RSN with only PASN is
`RsnOther`), 22 → `AkmSuite::FtIeee8021xSha384Akm22` (enterprise), 23 →
`AkmSuite::Ieee8021xSha384` (enterprise). Type 13 keeps its existing name
`FtIeee8021xSha384`; the type-22 variant carries the number in its name to
avoid a rename of the existing public variant. Neither 22 nor 23 alone
yields a WPA3-Enterprise label (no public WPA3 text checked here assigns
them one), so they classify as `Wpa2Enterprise`.

## WPA3-Enterprise labelling (follow-up followup-01)

The Wi-Fi Alliance WPA3 Specification PDF requires a login, so the rule is
taken from a public paraphrase: AOSP `ScanResultUtil`
(`isScanResultForWpa3EnterpriseOnlyNetwork`,
`isScanResultForWpa3EnterpriseTransitionNetwork`,
`isScanResultForEapSuiteBNetwork`, Apache-2.0; read from the mirror
https://github.com/Reginer/aosp-android-jar, `android-36/src/android/net/wifi/util/ScanResultUtil.java`),
whose comments cite WPA3 Specification section 3.2 (only mode) and 3.3
(transition mode). Supporting secondary sources: Meraki "WPA3 Encryption
and Configuration Guide" (WPA3-Enterprise defined by the 802.1X-SHA256 AKM;
plain 802.1X stays WPA2 even with PMF enforced) and
https://mrncciew.com/2020/08/17/wpa3-enterprise/ (WPA3 Specification 2.0
summary: PMF required in only mode; MFPC=1, MFPR=0 in transition mode;
AKM 12/13 for 192-bit mode).

Rule implemented in `profile::classify_rsn`:

| Condition | Label |
|---|---|
| AKM 12 present | `Wpa3Enterprise192` (PMF bits do not change the label; `assess` reports `Wpa3PmfNotRequired` when MFPR is clear, as for SAE and OWE) |
| AKM 5, no AKM 1, MFPC=1, MFPR=1, no WEP/TKIP group or pairwise cipher | `Wpa3Enterprise` |
| AKM 5 and (AKM 1 or AKM 3), MFPC=1, MFPR=0, no WEP/TKIP | `Wpa3EnterpriseTransition` |
| any other 802.1X / FILS AKM set | `Wpa2Enterprise` |

Changes from the first version: AKM 1 + 5 with MFPR=1 was `Wpa3Enterprise`
and is now `Wpa2Enterprise` (AOSP: only mode does not enable EAP/SHA1;
transition mode has MFPR clear). MFPR without MFPC, and WEP/TKIP ciphers,
now rule out both WPA3-Enterprise labels. AKM 1 alone with MFPR=1 stays
`Wpa2Enterprise`. AKM 3 is still accepted as the legacy AKM of transition
mode (AOSP checks AKM 1 only; the WPA3 2.0 summary lists AKMs 1, 3 and 5).

## Open questions

- Confirm AKM selector table entries 19–25 and transition-mode wording against IEEE 802.11-2024 / current WPA3 specification.
- Should AKM 13 (FT-802.1X-SHA384, hostapd "FT-802.1X-SUITE-B-192") alone
  also yield `Wpa3Enterprise192`? The WPA3 2.0 summary lists AKM 12 or 13
  for 192-bit mode; AOSP checks AKM 12 only. Currently `Wpa2Enterprise`
  (rationale in "WPA3-Personal ciphers and AKM 13" below).
- Should AKM 3 + 5 count as WPA3-Enterprise transition (kept)?
- Should the WEP/TKIP exclusion also apply to the WPA3-Personal labels? Open:
  not done, evidence insufficient (see below).
- Whether to treat WPA2-Personal (PSK without SAE) as a policy finding of its own (currently not reported).
- Whether to parse RSNXE (ID 244) for SAE-H2E and the OWE transition BSSID/SSID.
- Whether to expose an `assess_parts` entry point for callers who already located elements with `embedded-sec-wifi-ie-analysis`.

## WPA3-Personal ciphers and AKM 13 (follow-up followup-03)

**WEP/TKIP and the WPA3-Personal labels: not changed (open).** The only
public paraphrase of the WPA3 Specification this crate cites, AOSP
`ScanResultUtil` (same mirror and file as above, re-read 2026-12-19), checks
ciphers and PMF bits only in its WPA3-Enterprise helpers (sections 3.2 / 3.3).
Its SAE helpers (`isScanResultForSaeNetwork`,
`isScanResultForPskSaeTransitionNetwork`) match the SAE AKM alone and check no
cipher and no PMF bit. The WPA3 Specification itself (section 2.2,
WPA3-Personal only mode) is behind a Wi-Fi Alliance login (fetch on
2026-12-19 redirected to a sign-in page), and the secondary sources found
(vendor integration guides, an Intel white paper) say WPA3 does not use
WEP/TKIP without quoting normative text. That is not enough to make the label
depend on ciphers, so WPA3-Personal labels stay AKM-defined, like the SAE PMF
handling (missing MFPR is the `Wpa3PmfNotRequired` finding, not a label
change). No information is lost: `assess` reports any advertised WEP or TKIP
cipher as `WepCipherSuite` / `TkipCipherSuite` (and `MixedTkipCcmp`)
regardless of the profile. The current behaviour is pinned by the unit test
`profile::tests::wpa3_personal_and_akm13_labels_are_akm_defined`. If the
specification text is confirmed to require "no WEP/TKIP" for WPA3-Personal
only and transition modes, the change is to apply the same `modern_ciphers`
test in `classify_rsn` and fall back to `Wpa2Personal` (or a new label).

**AKM 13 alone: unchanged, stays `Wpa2Enterprise`.** Rationale:

- AOSP `isScanResultForEapSuiteBNetwork` checks the Suite B 192-bit AKM 12
  only; the WPA3 2.0 summary that lists "AKM 12 or 13" is a secondary source.
- AKM 13 is an FT (fast BSS transition) AKM. A 192-bit BSS that offers FT
  would normally also advertise AKM 12 for initial association, and AKM 12
  already yields `Wpa3Enterprise192` whatever else is present.
- Labelling AKM 13 alone as WPA3-Enterprise 192-bit would claim a stronger
  profile on secondary evidence; leaving it as `Wpa2Enterprise` understates
  rather than overstates.
