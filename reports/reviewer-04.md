# reviewer-04 — independent static review

Date: 2026-12-19. Method: reading only. No cargo, rustc, tests, examples or scripts were run, and no git state was changed. Confidence ratings below are estimates, not compilation results.

## crates/embedded-sec-wifi-ie-analysis

| Location | Issue | Status |
|---|---|---|
| src/validate.rs:391 | `*channel < min \|\| *channel > max` triggers clippy `manual_range_contains`, which fails the documented `clippy -D warnings` command | FIXED: now `!(min..=max).contains(channel)`, same behaviour |
| src/lib.rs:10 | Intra-doc link `[`validate`]` is ambiguous: the private module and the function share a name | FIXED: `fn@validate` |
| tests/validation.rs:93, src/validate.rs:330 | Lines probably wider than rustfmt's 100 columns | OPEN (formatting only) |

Checked with no errors found:
- Imports and visibility. Derives: `Report<N>` with `[Finding; N]` for any N, `Finding::PLACEHOLDER` repeat. `Display` on the IDs used by `Error`.
- Closure borrows in `validate`. Scrutinee assignment in `check_element`.
- APIs available at MSRV 1.81: `first_chunk`, `div_ceil`, let-else.
- proptest features: `collection::vec` works without `bit-set`, according to the local registry source for proptest 1.12.0.
- Fuzz and integration tests use only the public API.
- Every test expectation was recomputed by hand, including the 57-octet beacon and its offsets, every truncation cut, the 256/257 budget, the 32/33 SSID cases and Display strings.

Definite compile errors found: 0. Estimated compile confidence: high.

## crates/embedded-sec-wifi-security-profile

| Location | Issue | Status |
|---|---|---|
| src/suite.rs:636 | Author's note: `SuiteList::iter -> impl Iterator<Item = T> + '_` | OK. In edition 2021, RPIT captures `T`; `'_` is the `&self` lifetime, and `T: 'a` is implied by the reference. `*slot` needs `Option<T>: Copy`, which `impl<T: Copy>` provides |
| src/lib.rs:15, src/policy.rs:35, src/profile.rs:117 | Intra-doc link to `assess` is ambiguous between the module and the function | FIXED: `fn@` disambiguator |
| src/rsn.rs:37 | `1 << 0` may trigger clippy `identity_op` | OPEN (uncertain) |
| src/profile.rs:166-171 | AKM 1 with MFPR=1 is classified `Wpa2Enterprise`; some platforms call it WPA3-Enterprise only. AKMs 21–23 (incl. 802.1X-SHA384) are `Unknown` | OPEN (needs a decision against the current spec; README already notes 21–23) |
| src/profile.rs:191 | Line wider than rustfmt's 100 columns | OPEN (formatting only) |

Protocol constants were checked against IEEE 802.11-2020 as recalled and the hostapd selector definitions, and all are correct:
- RSNE layout and little-endian integers.
- Cipher types 0–13; type 3 is reserved.
- AKM types 1–20, 24 and 25.
- MFPR is bit 6 and MFPC is bit 7. PTKSA replay counter is bits 2–3.
- The Privacy bit is bit 4 of Capability Information.
- WPA OUI 00-50-F2 type 1. OWE transition prefix 50-6F-9A:1C.
- Defaults when fields are omitted: CCMP-128 and AKM 1 for RSN; TKIP and 802.1X for WPA.

Every hand-derived vector was verified byte by byte (lengths, offsets, parsed fields, exact finding sets):
- rsn.rs: WPA2_PSK and the 44-octet full element.
- wpa.rs: WPA_TKIP_PSK.
- tests/vectors.rs: all 13 bodies.
- The example's 31-octet region and the lib.rs doc example.

Definite compile errors found: 0. Estimated compile confidence: high.
