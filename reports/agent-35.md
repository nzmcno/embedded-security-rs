# Report agent-35 — matter-onboarding-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git operations. Only owned paths were written.

## Decision

| Capability | Decision | Output |
|---|---|---|
| matter-onboarding-audit (P2) | CREATE `embedded-sec-matter-onboarding-audit` | crate + `specifications/matter-onboarding-audit.md` + `tasks/matter-onboarding-audit.md` |

## Work taken over

A previous worker had left the specification, `Cargo.toml`, `fuzz/Cargo.toml`, `.gitignore` and the licence files. The licence files are identical to the root copies.

Re-verified on 2026-12-23 against connectedhomeip tag v1.6.1.0 (the tag resolves to commit 3bcdd56b…) and the Matter 1.0 PDF: every cited file and line, field widths and order, Base-38 alphabet and method, manual code encoding, the invalid passcode list, test credentials, Vendor ID ranges, and the SDK release that introduced each discovery bit. The crate comparison was checked against downloaded crate sources.

Changed in the specification:

1. Removed `matches_passcode(u32)` and the QR-versus-manual-code comparison. Both answer passcode guesses, and there are fewer than 10^8 values.
2. Removed the public Base-38 functions. Decoding a payload hands out the bytes that hold the passcode.
3. Replaced the `PasscodeClass` getter with three boolean checks.
4. `MOB-VID-TEST` is now production-only, as the task states. `MOB-DISCRIMINATOR-TEST` dropped from Medium to Low, because one in 4096 random discriminators matches.
5. Corrected the claim that the SDK ignores spaces in manual codes. It strips only `-`; accepting spaces is this crate's own choice.
6. Added `matter-commissioning` 0.11.0 and `verhoeff-checksum` 0.1.0 to the comparison. The former prints the passcode in two error messages.

## Static self-review (as reviewer and compiler)

Read all sources, tests, example, fuzz target and documents. Recomputed by hand: four Verhoeff walks, three complete QR vectors, the first-group values of the other Base-38 vectors, five manual code vectors, and all error offsets asserted in tests.

Fixed during review:

- `tests/decoding.rs`: an array of tuples mixed `&[u8]` and `&[u8; N]`; gave it an explicit type.
- `tests/findings.rs`: comparisons with an untyped `[]`; replaced with a typed constant.
- `src/audit.rs`: `f.write_str(match …)` also used `f` in one arm; split into two statements.
- `src/base38.rs`: gave the shift operand an explicit type.
- The documented maximum of findings per payload was 10; it is 9.

## Unresolved issues and assumptions

- Nothing compiled. Constructs worth a look first: the closure with four captured variables in `parse_content`, and `#[path = "../src/test_support.rs"]` shared by unit tests, integration tests and the fuzz target.
- Only Matter Core 1.0 was read. Later versions need a request form that asks for personal data. The discovery bits 3 to 5 come from the SDK, not from specification text.
- `MOB-PASSCODE-TEST` and `MOB-PASSCODE-DISALLOWED` necessarily narrow the passcode to one or twelve public values. The messages contain no digits.
- Internal passcode copies are not zeroized.
- The `libfuzzer-sys` licence is unverified at an exact version.
- `rustfmt` was not run; long struct literals in the tests will probably be reflowed.
