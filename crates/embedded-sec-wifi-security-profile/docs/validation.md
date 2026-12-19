# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cd crates/embedded-sec-wifi-security-profile
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo +1.81 check --no-default-features   # MSRV check
cargo run --example assess_beacon
cd fuzz && cargo +nightly fuzz run parse_rsne -- -max_total_time=300
cd fuzz && cargo +nightly fuzz run assess_ies -- -max_total_time=300
```

## Hardware validation plan

1. Build for `xtensa-esp32s3-none-elf`; record code size and `size_of::<Assessment<8>>()`, `size_of::<Rsne>()`.
2. On an ESP32-S3 in an authorized lab, feed Beacon IE regions from lab APs configured (by the operator) as Open, OWE, WPA2-PSK with/without PMF, WPA3-SAE, WPA3 transition and WPA2/WPA mixed; compare profiles and findings with the AP configuration.
3. Measure worst-case cycles of `assess` on a 2304-octet IE region and stack high-water mark.
4. Cross-check hand-derived vectors against an independent decoder on synthetic captures only.

## Authored tests

- `src/suite.rs`: RSN/WPA cipher and AKM selector mapping for all 256 types, family exclusivity, set predicates vs. per-suite predicates, selector byte round trip and Display, `SuiteList` capacity overflow.
- `src/wire.rs`: little-endian reads, truncation without consumption, list count checks incl. 0xFFFF fast failure.
- `src/rsn.rs`: hand-derived WPA2-PSK vector (byte-by-byte comment), truncation at every offset with expected fields, version-only defaults, versions 0/2/256, full element with PMKID list and trailing octets, more suites than capacity (TKIP beyond capacity still detected), zero-count lists.
- `src/wpa.rs`: hand-derived WPA TKIP/PSK vector, non-WPA vendor bodies, truncation at every offset, unsupported version, capabilities and trailing octets.
- `src/profile.rs`: every profile rule incl. boundary combinations (AKM 5 without MFPR, 1+5 without MFPC, SAE-EXT-KEY, unknown AKM, empty AKM list, absent AKM list default).
- `src/assess.rs`: bounded locate (truncation, budget at limit and limit-1, duplicates, OWE transition), suppression, capacity 0, Display.
- `tests/vectors.rs`: hand-derived RSNE vectors (WPA2-PSK, WPA3-SAE, WPA3 transition, WPA3-Enterprise 192-bit, OWE, WPA/WPA2 mixed, enterprise transition, unknown AKM, overflow, empty lists) and WPA vector through `assess`, with exact finding sets; Privacy-only, open, OWE transition, MFPR-without-MFPC, WEP cipher, malformed RSN/WPA, duplicate RSN, truncated region, element budget, policy suppression/override.
- `tests/properties.rs` (proptest): parsers and `assess` never panic, finding counters consistent, RSNE encode→parse round trip incl. capacity overflow and set completeness, SAE-only always `Wpa3Personal`.
- `fuzz/fuzz_targets/parse_rsne.rs`, `fuzz/fuzz_targets/assess_ies.rs`: no panic plus cheap invariants.

## Static review (independent)

- Reviewer: reviewer-04. Date: 2026-12-19. Method: reading only. Nothing was compiled or run, and Validation stays **NOT_RUN**.
- Files read: every file in `src/`, `tests/`, `examples/` and `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/` and `THIRD_PARTY_NOTICES.md`.
- What was checked:
  - `SuiteList::iter -> impl Iterator<Item = T> + '_` (the author's compile-risk note). This is accepted in edition 2021. RPIT captures `T`, `+ '_` captures the `&self` lifetime, and `T: 'a` is implied by `&'a SuiteList<T>`. `filter_map(|slot| *slot)` needs `Option<T>: Copy`, which the `T: Copy` impl bound provides.
  - Trait bounds in `const fn` inside `impl<T: Copy>` have been stable since 1.61.
  - API availability at the 1.81 MSRV: `split_first_chunk` (1.77), `split_at_checked` (1.80), const `Option::as_ref`.
  - Function items `CipherSuite::bit` and `from_rsn_selector` passed as `impl Fn` arguments.
  - Matching on `out.profile` while calling `out.push` inside the arms (no bindings, so no borrow conflict).
  - Copying `Option<SuiteList<_>>` out through `&Rsne` in tests and the example.
  - All derives needed by `assert_eq!` and the `Hash` derives (`ParseError` inside `FindingKind`).
  - Integration tests and fuzz targets use only the public API.
  - No input-reachable indexing. Suite lists are length-checked before the loop.
- Protocol constants, checked against IEEE 802.11-2020 as recalled (clause 9.4.2.24.2 and 9.4.2.24.3 tables, RSN Capabilities) and against the hostapd/wpa_supplicant selector definitions:
  - RSNE field order and little-endian integers. Defaults: CCMP-128 for group and pairwise, AKM 00-0F-AC:1.
  - Cipher types 0 to 13; type 3 is reserved.
  - AKM types 1 to 20, plus 24 (SAE-EXT-KEY) and 25 (FT-SAE-EXT-KEY).
  - RSN Capabilities: MFPR is bit 6 (0x0040), MFPC is bit 7 (0x0080), PTKSA replay counter is bits 2–3.
  - The Privacy bit is bit 4 of Capability Information.
  - WPA OUI 00-50-F2 type 1, with WPA cipher and AKM types.
  - OWE Transition Mode prefix 50-6F-9A:0x1C.
  - All of these were found correct.
- Hand-derived vectors checked byte by byte for length, field offsets, parsed values and the exact finding sets they produce:
  - `rsn.rs` WPA2_PSK (20 octets) and the full element (44 octets: PMKID at 22..37, GMC at 38..41).
  - `wpa.rs` WPA_TKIP_PSK (22 octets; boundaries 6/10/16/22).
  - `tests/vectors.rs`: RSNE_WPA2_PSK (20), RSNE_WPA3_SAE (20), RSNE_WPA3_TRANSITION (24), RSNE_WPA3_192 (26), RSNE_OWE (20), RSNE_MIXED (24), WPA_TKIP_PSK (22), unknown-AKM (24), enterprise transition (24), overflow body (52), empty-lists body (10) and the OWE transition body (14).
  - `examples/assess_beacon.rs` (31 octets, RSN length 0x18).
  - The lib.rs doc example.
  - All were consistent.
- Fixes made: the rustdoc links to `assess` in `src/lib.rs`, `src/policy.rs` and `src/profile.rs` are now `fn@...`. The private module `assess` and the function `assess` share a name, so the links would be ambiguous. No code changes.
- Open issues (none blocking):
  1. Possible clippy `identity_op` warning on `RsnCapabilities::PREAUTHENTICATION = 1 << 0` (`src/rsn.rs:37`). It is unclear whether clippy flags `1 << 0`; check with `clippy -D warnings`.
  2. Classification interpretation, needing a decision against the current WPA3 specification:
     - AKM 00-0F-AC:1 with MFPR=1 is classified `Wpa2Enterprise`. Some platforms label this WPA3-Enterprise only.
     - AKM 23 (802.1X-SHA384, 802.11-2024) and 21/22 are `Unknown` and raise `UnknownAkm`. This is already documented in the README.
  3. The line at `src/profile.rs:191` is wider than rustfmt's 100 columns. That only affects formatting.

## Follow-up (followup-01)

- Date: 2026-12-19. Validation: **NOT_RUN** (authoring only; nothing compiled or executed).
- `src/suite.rs`: AKM types 21 (`Pasn`), 22 (`FtIeee8021xSha384Akm22`), 23 (`Ieee8021xSha384`) added
  to `from_rsn_selector`, `name`, `bit`, `is_enterprise` and `ENTERPRISE_MASK`; unit test extended.
- `src/profile.rs`: WPA3-Enterprise rule (AKM 5 without AKM 1, MFPC+MFPR, no WEP/TKIP;
  transition AKM 5 + 1/3, MFPC only, no WEP/TKIP); new tests `wpa3_enterprise_labelling_rule`,
  `akm_types_21_to_23`; long helper line wrapped.
- `src/rsn.rs`: `RsnCapabilities` constants as hex (`identity_op`).
- `tests/vectors.rs`: new hand-derived vectors `enterprise_akm_1_and_5_with_pmf_required_is_wpa2_enterprise`,
  `enterprise_only_mode_akm_5`, `akm_23_is_recognised_enterprise`,
  `suite_b_192_without_pmf_required_keeps_label_and_reports`.
- Evidence for the AKM table and the labelling rule: `docs/design.md`.

## Follow-up (followup-03)

Validation: NOT_RUN. Static edit only; nothing was compiled or executed.

- followup-01 open question "WEP/TKIP exclusion for WPA3-Personal labels":
  DECLINED (documented as open). The cited AOSP `ScanResultUtil` paraphrase
  applies cipher/PMF checks only to WPA3-Enterprise; the WPA3 Specification
  PDF requires a login. `classify_rsn` is unchanged.
- AKM 13 handling unchanged (`Wpa2Enterprise` when alone); rationale added to
  `docs/design.md`.
- New unit test `profile::tests::wpa3_personal_and_akm13_labels_are_akm_defined`
  pins both behaviours (SAE + TKIP/WEP group, SAE/PSK transition + TKIP
  pairwise, AKM 13 alone).
- Run later: `cargo test --lib profile` and the commands listed above.
