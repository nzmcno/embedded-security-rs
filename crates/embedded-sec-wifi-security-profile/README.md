# embedded-sec-wifi-security-profile

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Interprets the security configuration an IEEE 802.11 access point advertises in a Beacon or Probe Response that the caller already received: the RSN element (IEEE 802.11-2020 clause 9.4.2.24), the pre-RSN WPA vendor element (OUI 00-50-F2, type 1), the OWE Transition Mode vendor element and the Capability Information Privacy bit. It classifies the result into a profile (Open, OWE, WEP, WPA, WPA2/WPA3 Personal and Enterprise, WPA3 192-bit, transition modes) and reports deprecated or weak settings — WEP, TKIP, WPA1, mixed TKIP+CCMP, missing PMF, optional PMF in WPA3 transition mode, unknown AKMs/ciphers, malformed elements — as typed findings under an explicit caller policy. For authorized, receive-only, defensive surveys; no keys, handshakes or credentials are handled (PMKIDs are counted, never stored).

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, unverified) |
| Dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API depends on it yet |
| `std` | no | implies `alloc`; links `std` (tests always do) |

## Example

```rust,ignore
use embedded_sec_wifi_security_profile::{
    assess, parse_rsne, FindingKind, SecurityPolicy, SecurityProfile, Severity,
};

// Capability Information (host u16) and the IE region of a Beacon body.
let capability_info = u16::from_le_bytes([0x11, 0x00]); // ESS + Privacy
let ies: &[u8] = &[/* ... 0x30, len, RSNE body ... */];

let mut policy = SecurityPolicy::recommended();
policy.wpa3_transition_pmf_optional = Some(Severity::Medium); // stricter house rule
policy.unknown_cipher = None;                                  // suppress

let a = assess::<8>(capability_info, ies, &policy);
match a.profile() {
    SecurityProfile::Wpa3Personal | SecurityProfile::Wpa3Enterprise192 => {}
    other => { let _ = other; }
}
for f in a.findings() { let _ = (f.kind, f.severity); }

// Lower level: parse an RSNE body directly.
let rsne = parse_rsne(&[0x01, 0x00, 0x00, 0x0f, 0xac, 0x04])?;
assert!(rsne.effective_akm_set().any_enterprise()); // default AKM 00-0F-AC:1
```

## API summary

- `parse_rsne(body) -> Result<Rsne, ParseError>`; `parse_wpa_ie(vendor_body) -> Result<WpaIe, ParseError>`; `is_wpa_vendor_body`.
- `Rsne` / `WpaIe`: optional fields as advertised, `SuiteList<T>` (first `MAX_LISTED_SUITES` = 8 suites + declared count), `CipherSet` / `AkmSet` (every declared suite), `effective_*` defaults.
- `CipherSuite`, `AkmSuite` (with `Unknown(SuiteSelector)`), `RsnCapabilities` (`mfp_required`, `mfp_capable`, ...).
- `classify(rsne, wpa, privacy, owe_transition) -> SecurityProfile`.
- `assess::<N>(capability_info, ies, &policy) -> Assessment<N>` (`profile`, `rsne`, `wpa`, `findings`, `finding_count`, `dropped`, `highest_severity`, `contains`).
- `SecurityPolicy` (one `Option<Severity>` per finding kind + `max_elements`), `Severity`, `Finding`, `FindingKind`.

## Classification rules (summary)

| Advertised | Profile |
|---|---|
| RSN with AKM 12 (Suite B 192-bit), any PMF bits (missing MFPR is a finding) | `Wpa3Enterprise192` |
| RSN with SAE-family AKM, no PSK-family | `Wpa3Personal` |
| RSN with SAE-family and PSK-family AKMs | `Wpa3PersonalTransition` |
| RSN with AKM 5, no AKM 1, MFPC and MFPR, no WEP/TKIP | `Wpa3Enterprise` |
| RSN with AKM 5 plus AKM 1 or 3, MFPC, no MFPR, no WEP/TKIP | `Wpa3EnterpriseTransition` |
| RSN with other 802.1X / FILS AKMs (incl. AKM 1 + MFPR, AKM 1 + 5 + MFPR, AKMs 22/23) | `Wpa2Enterprise` |
| RSN with PSK-family AKMs | `Wpa2Personal` |
| RSN with OWE AKM only | `Owe` |
| WPA element only | `Wpa1Personal` / `Wpa1Enterprise` / `Wpa1Other` |
| Privacy bit only | `WepImplied` |
| Nothing (± OWE transition element) | `Open` / `OpenOweTransition` |
| Malformed RSN (or malformed WPA without RSN) | `Indeterminate` |

## Resource use (estimates, not measurements)

- No heap, no recursion. IE walk bounded by `policy.max_elements` (default 256) and input length; suite loops bounded by the element body length.
- `Rsne` ≈ 140 bytes, `WpaIe` ≈ 130 bytes (two `SuiteList`s of 8 entries each); `Assessment<N>` ≈ 300 bytes + `N × ~12` bytes on 32-bit targets (estimates; `size_of` not measured).

## Limitations and unsupported cases

- Findings describe what is advertised; any transmitter can advertise anything. Nothing here proves enforcement or authenticity.
- Profile names mirror Wi-Fi Alliance terminology but are not certification statements. Transition-mode rules paraphrase the Wi-Fi Alliance WPA3 Specification and should be re-checked against its current version.
- AKMs 21 (PASN), 22 (FT-802.1X-SHA384, not the Suite B one), 23 (802.1X-SHA384), 24/25 (SAE-EXT-KEY) come from post-2020 amendments and are taken from hostapd `src/common/wpa_common.h` (see `docs/design.md`), not from the standard text. PASN belongs to no profile family. Other unassigned types are `Unknown` (and trigger `UnknownAkm`). Verify the table during validation.
- WPA3-Enterprise labels follow the WPA3 Specification sections 3.2 / 3.3 as paraphrased in the Android Open Source Project (`ScanResultUtil`); the primary specification text was not available for this review.
- WPA3-Personal labels are AKM-defined: an SAE network that also advertises WEP or TKIP is still labelled `Wpa3Personal` / `Wpa3PersonalTransition` (the cipher is reported as a `WepCipherSuite` / `TkipCipherSuite` finding). No public normative text was found to justify a cipher condition in the label; see `docs/design.md`. AKM 13 alone is labelled `Wpa2Enterprise`.
- WPA element defaults (TKIP, 802.1X when fields are omitted) follow the conventional WPA specification behaviour; verify.
- The OWE Transition Mode element is recognised by its Wi-Fi Alliance OUI/type prefix only; its BSSID/SSID payload is not parsed.
- RSNXE (SAE hash-to-element), WPS, Hotspot 2.0, FILS details and per-STA negotiated settings are out of scope.
- If the IE region is truncated or the element budget is exhausted, elements after that point are unseen; the profile is computed from what was seen and a finding records the gap.

## Reused crates vs. new code

All code is new and dependency-free. `ieee80211` 0.5.9 parses RSNEs but provides no classification or findings and requires Rust 1.87; `libwifi` is std/heap-based; `radiochron` requires `alloc` and only reports aggregate open/legacy findings. See `docs/design.md`. This package deliberately does not depend on `embedded-sec-wifi-ie-analysis`; it walks the IE region with its own small bounded loop.

## License

Licensed under either of MIT or Apache-2.0 at your option.
