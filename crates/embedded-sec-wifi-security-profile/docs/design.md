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

## Open questions

- Confirm AKM selector table entries 19–25 and transition-mode wording against IEEE 802.11-2024 / current WPA3 specification.
- Whether to treat WPA2-Personal (PSK without SAE) as a policy finding of its own (currently not reported).
- Whether to parse RSNXE (ID 244) for SAE-H2E and the OWE transition BSSID/SSID.
- Whether to expose an `assess_parts` entry point for callers who already located elements with `embedded-sec-wifi-ie-analysis`.
