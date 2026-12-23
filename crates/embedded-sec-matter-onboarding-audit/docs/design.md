# Design

## Problem

Find defects in the onboarding codes of Matter devices during manufacturing QA, without turning the audit tool into a source of leaked passcodes. The full specification is `../../../specifications/matter-onboarding-audit.md`.

## Non-goals

Commissioning, generating codes, reading QR images, parsing TLV elements, NFC wrapping, batch uniqueness checks, and anything that returns or compares the passcode.

## Evidence of gap (links, date checked)

Checked 2026-12-19/20 and again 2026-12-23. Negative search results are not proof of absence.

| Crate | Why not reused |
|---|---|
| [`rs-matter-pairing` 0.5.1](https://crates.io/crates/rs-matter-pairing) | Rust 1.92; public `passcode()`; rejects reserved flows, truncates reserved discovery bits and ignores padding |
| [`matter-commissioning` 0.11.0](https://crates.io/crates/matter-commissioning) | Rust 1.89; `ring` and `rustls-webpki` dependencies; error messages print the passcode |
| [`matter_setup_code` 0.1.1](https://crates.io/crates/matter_setup_code) | Edition 2024; not `no_std` |
| [`verhoeff` 1.0.0](https://crates.io/crates/verhoeff) | Suitable, but replaces only about 30 lines |

## Structure

| Module | Role |
|---|---|
| `base38`, `verhoeff` | Private text algorithms |
| `passcode` | Private newtype: three checks, redacted `Debug`, nothing else |
| `qr`, `manual` | Text to `QrPayload` / `ManualCode` |
| `audit` | Policy, findings, severities |
| `test_support` | Test-only encoder, shared with `tests/` and `fuzz/` through `#[path]` |

The test encoder uses its own algorithms (formula-based group multiplication, division-based Base-38) so that a decoder error is not mirrored in the test data.

## Decisions

- **No comparison with a caller-supplied value.** There are fewer than 10^8 passcodes, so any equality check can be looped to recover the secret. This excludes a `matches_passcode` function, `PartialEq` and `Hash` on the payload types, and a QR-versus-manual-code check.
- **No public Base-38 or Verhoeff functions.** Decoded payload bytes contain the passcode. A check-digit function narrows down missing digits.
- **Errors carry offsets and counts only.** An error that names the offending character or the expected check digit would leak part of the code into QA logs.
- **Field values are data, not errors.** Reserved flows, reserved discovery bits and non-zero padding decode successfully, so the audit can report all of them at once.
- **Test Vendor IDs are reported for production only.** They are the right choice for development units. The test passcode and discriminator stay visible at `Info` there.
- **The test discriminator is Low, not High.** One in 4096 correctly randomised units has it.
- **An unsupported version is an error, not a field value.** The other fields cannot be interpreted, and a different layout could place passcode bits where version 0 has a public field. No payload value exists for such a code, so nothing can be printed by accident.

## Invariants

- No panic on any input. Input length is capped before any loop runs.
- The check digit is verified before any field of a manual code is interpreted.
- `len + dropped` equals the number of findings detected; `highest_severity` covers dropped ones.

## Resource limits (estimates)

See the README. Only the 11 fixed bytes and two TLV bytes of a QR payload are kept while decoding.

## Error model

`Error` describes why a text cannot be decoded. The `audit_*_text` functions convert it into `FindingKind::Undecodable`. In a concatenated text, an undecodable payload does not stop the others.

## Dependencies and features

No runtime dependencies. `alloc` and `std` are reserved. Dev: `proptest`. Fuzz: `libfuzzer-sys` in a separate package.

## Threat model

- Hostile text: bounded work, checked access, fuzzed.
- Leakage through logs and exports: excluded by the types and tested in `tests/redaction.rs`.
- Out of scope: an attacker who can read process memory, and callers who log the input text.

## Open questions

- Zeroizing the internal passcode copies would need the `zeroize` crate or `unsafe`.
- Specification versions after 1.0 were not read (CSA distributes them through a request form). Rules beyond discovery bits may have changed.
- Spaces in manual codes are accepted; the SDK parser strips only `-`.
