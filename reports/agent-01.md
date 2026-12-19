# Report agent-01

Date: 2026-12-19. Phase: authoring only. Nothing compiled or executed. Validation: NOT_RUN.

## Capabilities

| Capability | Decision | Package | Status |
|---|---|---|---|
| wifi-ie-analysis (P0) | CREATE | crates/embedded-sec-wifi-ie-analysis (22 files) | STATIC_REVIEWED |
| wifi-security-profile (P0) | CREATE | crates/embedded-sec-wifi-security-profile (27 files) | STATIC_REVIEWED |

Specifications: `specifications/wifi-ie-analysis.md`, `specifications/wifi-security-profile.md` (written before code). Tasks: `tasks/wifi-ie-analysis.md`, `tasks/wifi-security-profile.md`.

## Research summary (2026-12-19; negative results are not proof of absence)

- `ieee80211` 0.5.9 (MIT OR Apache-2.0, `#![no_std]` verified in src/lib.rs): typed element and RSNE parsing, extension-ID handling. Missing: validation findings, classification, policy. Declares `edition = "2024"`, `rust-version = "1.87.0"`; default features `crypto` + `defmt`. A feature-gated bridge would break MSRV 1.81, so none was added.
- `libwifi` 0.5.0 (MIT OR Apache-2.0): std-only, `Vec`-based `StationInfo` with RSN/WPA info. No findings.
- `radiochron` 0.6.0 (MIT OR Apache-2.0): `no_std + alloc` IE summary and aggregate "open/legacy security" finding; silently stops on truncation; requires serde/serde_json and alloc; no TKIP/PMF/transition/unknown-AKM findings or caller policy.
- `packet-dissector-ieee80211` 0.6.3, `radiotap` 1.3.0: dissection / radiotap only.

## Static self-review (mandatory)

Every file was re-read as a reviewer/compiler. Findings and fixes:

1. Spec drift: `Error::TruncatedHeader`/`TruncatedBody` gained an `id` field during coding; spec updated to match.
2. Test arithmetic: `full_element_with_pmkid_and_trailing` length was 44, not 46; offsets for the PMKID/group-management truncation cases corrected (38 valid, 40 truncated).
3. Added `CipherSet::from_mask` / `AkmSet::from_mask` (`pub(crate)`) that the parsers required.
4. Confirmed no `unwrap`/`expect`/unchecked indexing in library code; `as` casts are lossless widenings (`u8 → usize`, `u16 → usize`) or masked 2-bit extractions.
5. MSRV 1.81 API use checked: `first_chunk`/`split_first_chunk` (1.77), `split_at_checked` (1.80), `usize::div_ceil` (1.73), `core::error::Error` (1.81), let-else (1.65). No let-chains, no `is_none_or`, no precise capturing.
6. Exhaustive matches re-checked for `ElementId::length_rule` / `order_rank` (22 variants) and `FindingKind` severity/Display mappings in both crates.
7. Redaction: `Element` and `Elements` have manual `Debug` without body bytes; findings in both crates carry no SSID/BSSID/PMKID. PMKIDs are skipped, only counted.
8. README/example/test names cross-checked against the public API (`validate`, `validate_with`, `Report::{summary, findings, dropped, is_clean, contains, has_severity_at_least}`; `assess`, `classify`, `Assessment::{profile, rsne, wpa, findings, finding_count, dropped, highest_severity, contains, owe_transition_advertised}`).

9. Reduced compile risk in tests: the closure in `profile.rs` tests became a nested `fn` (no closure-argument coercion), and `tests/vectors.rs::region` now takes `&[Vec<u8>]` (no array-literal `&Vec<u8>` → `&[u8]` coercion).

Residual compile-risk spot worth a first look when validation runs: `impl Iterator<Item = T> + '_` returned from `SuiteList<T>::iter`, and proptest with `default-features = false, features = ["std"]` (template choice).

## Unresolved issues / assumptions

- Element ID values (244 RSN Extension; extension IDs 32/35/36) and the Beacon element-order subset are from memory of IEEE 802.11-2020 and need checking against the standard text; clause numbers other than 9.4.2.1 / 9.4.2.24 are approximate.
- AKM selectors 24/25 (SAE-EXT-KEY) are post-2020; 21–23 are deliberately `Unknown` and raise `UnknownAkm`.
- OWE Transition Mode prefix 50-6F-9A type 0x1C and WPA default ciphers (TKIP / 802.1X when fields are omitted) need verification.
- WPA3-Enterprise classification (AKM 5 + MFPR; transition = AKM 5 + 1/3 with MFPC, no MFPR) paraphrases the WPA3 Specification; the exact version is not pinned.
- Default policy severities are opinions, documented as such.
- Profile is computed from the elements seen before a truncation or budget stop (finding records the gap).
- `proptest` / `libfuzzer-sys` licences taken from crates.io metadata, not from the licence files at the resolved version (marked UNVERIFIED).
