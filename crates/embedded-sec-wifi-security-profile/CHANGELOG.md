# Changelog

## Unreleased

- Follow-up (followup-01): AKM suite types 21–23 are now named: `AkmSuite::Pasn` (21, no profile family), `AkmSuite::FtIeee8021xSha384Akm22` (22, enterprise) and `AkmSuite::Ieee8021xSha384` (23, enterprise); they no longer raise `UnknownAkm`. Sources in `docs/design.md` (hostapd `wpa_common.h`/`defs.h`, hostap list, Wireshark). New variants are additive (`AkmSuite` is `#[non_exhaustive]`).
- Follow-up (followup-01): WPA3-Enterprise labelling changed to the WPA3 Specification 3.2/3.3 rule as paraphrased by AOSP: `Wpa3Enterprise` now also requires AKM 1 absent, MFPC set and no WEP/TKIP cipher (AKM 1 + 5 with MFPR is now `Wpa2Enterprise`, was `Wpa3Enterprise`); `Wpa3EnterpriseTransition` also requires no WEP/TKIP cipher. `Wpa3Enterprise192` is unchanged (AKM 12 labels; missing MFPR remains a finding). Rule documented in `src/profile.rs` and `docs/design.md`.
- Follow-up (followup-03): no behaviour change. The WEP/TKIP exclusion is
  deliberately not applied to `Wpa3Personal` / `Wpa3PersonalTransition`: the
  cited AOSP paraphrase checks ciphers only for WPA3-Enterprise and the WPA3
  Specification text was not obtainable; WEP/TKIP remain reported as
  findings by `assess`. AKM 13 alone stays `Wpa2Enterprise`. Rationale in
  `docs/design.md` ("WPA3-Personal ciphers and AKM 13"); new unit test
  `wpa3_personal_and_akm13_labels_are_akm_defined`. Not compiled, tests not
  run.
- Follow-up (followup-01): `RsnCapabilities` bit constants written as hex literals (clippy `identity_op` on `1 << 0`); over-long test helper line wrapped.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `parse_rsne` (IEEE 802.11-2020 clause 9.4.2.24), `parse_wpa_ie`, bounded `SuiteList`, `CipherSet` / `AkmSet`.
- `classify` → `SecurityProfile`; `assess` → `Assessment<N>` under `SecurityPolicy`.
- Unit, integration (hand-derived RSNE vectors), proptest and fuzz targets authored (not executed).
- Static review (reviewer-04): intra-doc links to `assess` disambiguated (`fn@`); no code changes.
