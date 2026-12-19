# Report followup-01 (follow-up on reviewer OPEN items)

Date: 2026-12-19. Method: authoring and static reading only. Nothing was
compiled, formatted, linted, tested or executed; Validation stays NOT_RUN in
every crate. No git state was changed. No dependencies were added.

Every changed crate has a CHANGELOG "Unreleased" line and a
"Follow-up (followup-01)" section in `docs/validation.md`.

## 1. embedded-sec-ble-ad-analysis (reviewer-02)

| Location | Change | Status |
|---|---|---|
| `src/beacon.rs:168-221` | Derived `Debug` removed from `IBeacon` and `EddystoneFrame`. Hand-written impls added, using a private `Redacted(&'static str)` placeholder. `IBeacon { proximity_uuid: <16 octets>, major: <redacted>, minor: <redacted>, measured_power: -59 }`. Eddystone: UID namespace/instance and EID become placeholders, URL shows `scheme` + `encoded_len`, TLM telemetry and TX power are kept. `Beacon`, `Classification` and `Summary` keep derived/existing `Debug` and inherit the redaction. | FIXED |
| `src/data.rs:217,235` | `UuidList` and `UuidIter` get hand-written `Debug` (width + count / remaining, `..`). `UuidIter` was also deriving `Debug` over `ChunksExact`, which prints bytes. | FIXED |
| `src/iter.rs:113` | `impl<'a> AdIter<'a>` → `impl AdIter<'_>`. This is the plain case: no method names `'a`. The `Iterator` impl keeps `'a` because `Item` uses it. | FIXED |
| Tests | `beacon::tests::ibeacon_debug_redacts_identifiers` and `eddystone_debug_redacts_identifiers` compare exact `Debug` strings and check that identifier values in decimal and hex are absent. `data::tests::debug_redacts_uuid_list_octets` and `tests/public_api.rs::summary_debug_does_not_print_beacon_identifiers` were also added. | added |
| `docs/design.md` | Threat-model paragraph and two open questions added. | updated |

Residual questions:
- `Uuid` (so also `AdData::ServiceData` `Debug`) still prints service UUID values. A vendor 128-bit UUID could be specific to one deployment.
- TLM advertising count and uptime are still printed. They are not identifiers but could help correlate frames.
- Not in scope and not changed: one pre-existing line in `src/beacon.rs` (TLM `temperature_256ths`, about 102 columns) and one in `src/error.rs` (104 columns) are over 100 columns.

## 2. embedded-sec-wifi-security-profile (reviewer-04)

| Location | Change | Status |
|---|---|---|
| (a) `src/suite.rs:255-275, 310-312, 370-371, 399-401, 432-434, 506-507` | AKM 21 → `AkmSuite::Pasn` (in no family). AKM 22 → `AkmSuite::FtIeee8021xSha384Akm22` (enterprise). AKM 23 → `AkmSuite::Ieee8021xSha384` (enterprise). Updated `from_rsn_selector`, `name`, `bit`, `is_enterprise` and `ENTERPRISE_MASK`. Type 13 keeps its name; the doc notes hostapd calls it FT-802.1X-SUITE-B-192. Additive only, because `AkmSuite` is `#[non_exhaustive]`. | FIXED |
| (a) sources | Cited in `docs/design.md`: hostapd `src/common/wpa_common.h` and `defs.h`, read via the GitHub mirror `greearb/hostap-ct` (w1.fi refused automated access); the 2023 hostap list patch "802.1X: Add support for AKM 23"; Wireshark `ieee80211_rsn_keymgmt_vals` (21 = PASN); Linux `ieee80211.h` (defines only up to 20, so it gives no evidence for 21–23). The IEEE 802.11-2024 text itself was not available. | documented |
| (b) `src/profile.rs:168-201` + module docs | Rule taken from the WPA3 Specification §3.2/§3.3 as paraphrased in AOSP `ScanResultUtil` (Apache-2.0, mirror `Reginer/aosp-android-jar`), supported by Meraki docs and a WPA3 2.0 summary. The Wi-Fi Alliance PDF needs a login. `Wpa3Enterprise` = AKM 5, no AKM 1, MFPC+MFPR, no WEP/TKIP. `Wpa3EnterpriseTransition` = AKM 5 + (1 or 3), MFPC, no MFPR, no WEP/TKIP. Everything else in the 802.1X/FILS family is `Wpa2Enterprise`. **Behaviour change:** AKM 1+5 with MFPR was `Wpa3Enterprise` and is now `Wpa2Enterprise`; MFPR without MFPC and WEP/TKIP ciphers now prevent WPA3 labels. AKM 1 alone with MFPR stays `Wpa2Enterprise`. AKM 12 still labels `Wpa3Enterprise192` whatever the PMF bits; missing MFPR is still reported as the `Wpa3PmfNotRequired` finding, consistent with how SAE and OWE are handled. | FIXED (decision documented in `docs/design.md` "WPA3-Enterprise labelling") |
| (b) tests | `profile::tests::rsn_profiles` changed: `[1,5]`+MFPR moved out. New: `wpa3_enterprise_labelling_rule`, `akm_types_21_to_23`. `suite::tests::akm_selectors_and_families` extended. New hand-derived vectors in `tests/vectors.rs:372,387,400,416`. | updated |
| (c) `src/rsn.rs:37-43` | `1 << 0` etc. → `0x0001`, `0x0002`, `0x0040`, `0x0080` (`identity_op`). | FIXED |
| (c) `src/profile.rs:216-228` | The over-long test helper line was wrapped; the helper now delegates to the new `rsne_with_ciphers`. | FIXED |
| README | Classification table and limitations updated. | updated |

Residual questions:
- Should AKM 13 alone yield `Wpa3Enterprise192`? The WPA3 2.0 summary lists 12 or 13; AOSP checks only the Suite-B-192 AKM.
- AKM 3+5 is kept as transition (AOSP requires AKM 1 specifically).
- Should the WEP/TKIP exclusion also apply to the WPA3-Personal labels?
- Confirm the 21–23 names against the IEEE 802.11-2024 table. The variant name `FtIeee8021xSha384Akm22` was chosen so the existing type-13 variant did not have to be renamed.

## 3. embedded-sec-capture-records (reviewer-07)

| Location | Change | Status |
|---|---|---|
| `src/linktype.rs:14-29, 116-145` | Decoding (`from_u16`, `From<u16>`) was already canonical. Derived `PartialEq`/`Eq`/`Hash` are replaced by impls that compare and hash `to_u16()`, so `Other(1) == Ethernet` and both hash the same. `LinkTypeField`'s derives stay consistent. New `LinkType::canonical()` for use before structural `match`. Equality semantics are documented on the type. | FIXED |
| Tests | `linktype::tests::decoding_is_canonical` and `hand_built_other_equals_named_variant` (uses `BuildHasher::hash_one` on the test host only). `tests/pcap_roundtrip.rs:55` round-trip. | added |
| `docs/design.md` | API table row updated. | updated |

Residual: `match` patterns stay structural, which is documented. A hand-built `Other(1)` does not match the `LinkType::Ethernet` pattern until `canonical()` is called.

## 4. embedded-sec-capture-redaction (reviewer-07)

| Location | Change | Status |
|---|---|---|
| `src/report.rs:78-87` | `#[non_exhaustive]` added to `Unparsed`. No test, example, fuzz target or doc outside `src/` builds it; they only read fields. | FIXED |
| `tests/ethernet.rs` (`truncated_vlan_tag`) | Added `..` destructuring and a `Display` check. | added |

## 5. embedded-sec-ndef-inspect (reviewer-11)

| Location | Change | Status |
|---|---|---|
| `src/tlv.rs:302` | `ControlTlv::size_units()`: raw 0 → 256 (lock bits for Lock Control, reserved bytes for Memory Control). The source is the Type 2 Tag specification as implemented by nfcpy `tt2.py` (`get_lock_byte_range`/`get_rsvd_byte_range`). `size()` stays raw. | FIXED |
| `src/tlv.rs:313` | `ControlTlv::lock_bytes()` = `size_units().div_ceil(8)` (const since 1.73). | added |
| `src/tlv.rs:118` | `Tlv::has_non_minimal_length()`: true when the 3-octet form encodes a value below 0xFF. This is an observation, not an error; iteration is unchanged. It is not a `policy::Finding`, because `Location` is record-based (open question in design). | FIXED (as accessor) |
| Tests | `control_tlv_size_zero_means_256` (0→256/32, 16→2, 1→1, 8→1, 9→2, 255→32), `non_minimal_three_octet_length_is_reported_not_rejected` (0x0003, 0x0000, the 1-octet form, boundary 0x00FE vs 0x00FF), and a proptest invariant in `tests/robustness.rs`. | added |
| README, `docs/design.md` | Updated. | updated |

## 6. network-baseline / network-flow-summary / arp-observation (reviewer-03)

| Location | Change | Status |
|---|---|---|
| `embedded-sec-network-baseline/README.md:63`, `docs/design.md:47` | `Deviations<M>` is now an unmeasured range: `56 × M + 16` to `64 × M + 24` bytes, with a note on pointer width, alignment and layout and advice to measure with `size_of`. | FIXED |
| `embedded-sec-network-flow-summary/tests/etherparse_bridge.rs:107,146` | `let frame = IPV4_TCP_SYN;` then `frame.get(..)`. | FIXED |
| `embedded-sec-arp-observation/tests/arp.rs:158-168` | `FRAME_REQUEST` and `FRAME_VLAN_REQUEST` are copied into locals before `.get(..)`. | FIXED |
| flow-summary README estimates | Unchanged. It has no `Deviations<M>`; reviewer-03 had already corrected `TopFlows<K>`. | no change needed |

## 7. embedded-sec-wifi-ie-analysis (reviewer-04)

| Location | Change | Status |
|---|---|---|
| `src/validate.rs:330` | `TruncatedHeader` match arm turned into a block. | FIXED |
| `tests/validation.rs:93` | The expected `bytes_walked` is bound to a local first. | FIXED |

## Static self-review notes

- MSRV: the library uses no API newer than 1.81. `u16::div_ceil` is const since 1.73. `BuildHasher::hash_one` (1.71) is used in tests only. No let-chains.
- No `unwrap`, `expect` or indexing in new library code. The new `Debug` impls use no `alloc`.
- I checked the expected `Debug` strings against the `DebugStruct` format (`Name { a: v }`, `finish_non_exhaustive` → `, .. }`) and string-continuation whitespace stripping.
- I did not compile or run anything, so none of the above is a compile or test result.

## Changed files

- `crates/embedded-sec-ble-ad-analysis/{src/beacon.rs, src/data.rs, src/iter.rs, tests/public_api.rs, CHANGELOG.md, docs/design.md, docs/validation.md}`
- `crates/embedded-sec-wifi-security-profile/{src/suite.rs, src/profile.rs, src/rsn.rs, tests/vectors.rs, README.md, CHANGELOG.md, docs/design.md, docs/validation.md}`
- `crates/embedded-sec-capture-records/{src/linktype.rs, tests/pcap_roundtrip.rs, CHANGELOG.md, docs/design.md, docs/validation.md}`
- `crates/embedded-sec-capture-redaction/{src/report.rs, tests/ethernet.rs, CHANGELOG.md, docs/design.md, docs/validation.md}`
- `crates/embedded-sec-ndef-inspect/{src/tlv.rs, tests/robustness.rs, README.md, CHANGELOG.md, docs/design.md, docs/validation.md}`
- `crates/embedded-sec-network-baseline/{README.md, CHANGELOG.md, docs/design.md, docs/validation.md}`
- `crates/embedded-sec-network-flow-summary/{tests/etherparse_bridge.rs, CHANGELOG.md, docs/validation.md}`
- `crates/embedded-sec-arp-observation/{tests/arp.rs, CHANGELOG.md, docs/validation.md}`
- `crates/embedded-sec-wifi-ie-analysis/{src/validate.rs, tests/validation.rs, CHANGELOG.md, docs/validation.md}`
- `reports/followup-01.md`
