# reviewer-32 — independent static review (wave 6)

Date: 2026-12-23. Method: reading only. No cargo, rustc, rustfmt, tests, examples or scripts were run; no state-changing git commands. Every "compiles" judgement is an **estimate**, not a compilation result.

Sources: connectedhomeip tag v1.6.1.0 (Apache-2.0), downloaded to the shared scratch directory and only read; the Matter Core 1.0 text already there. The download overwrote the copies of the same tagged files that an earlier worker had left in `chip/`.

Assigned crate: `embedded-sec-matter-onboarding-audit`. Every file in `src/`, `tests/`, `examples/`, `fuzz/`, the manifests and the documents were read, except the licence texts.

## Definite compile errors: 0. Definite library logic errors: 0

## Fixed

| File | Issue | Fix |
|---|---|---|
| `tests/redaction.rs:84-113` | Coverage gap. `QrPayloads` borrows the text as `&[u8]`. If its manual `Debug` were replaced by a derived one, it would print the code text as `[75, 54, …]`, and no search pattern matched that. | Added `byte_list` and patterns for the passcode groups of the Base-38 text, packed bytes 7 to 10, and digits 2-6 of the manual code as ASCII and as values. |
| `src/audit.rs:129` | Vendor IDs 0xFFF5–0xFFFF were attributed to an "unallocated range (§2.5.2)". Table 1 does not list them and refers to the CSA database for all other allocations. | Comment now says that, and cites the SDK rejection (`SetupPayload.cpp:107`, `CHIPVendorIdentifiers.hpp:60-63`). |
| `src/verhoeff.rs:1-5`, `docs/validation.md`, specification | Claimed that the tests derive both tables from the group law. The permutation test derives rows from row 1 only. | Corrected. |
| `README.md`, specification (threat model) | "One of twelve" is not the narrowest public result. | See the first point below. |

`CHANGELOG.md` and `docs/validation.md` updated. No library behaviour changed.

## Points named by the coordinator

**Passcode exposure.** No public route returns the passcode or recovers it by repeated queries. No public function takes a value to compare; the payload types have no `PartialEq`, `Hash` or `Clone`; `value_for_test` and `test_support` are `cfg(test)`. What the outputs do give:

- `passcode_is_disallowed()` with `passcode_is_out_of_range()` splits the twelve listed values into two (0, 99999999) and ten. All are public, invalid values. Now documented.
- `Base38ChunkOverflow { position }` says that a group is at least 2^24 (or 2^16, 2^8). About 79 % of five-character groups satisfy this, so it reveals about 0.3 bit, and only about a text that is not a valid code. `ManualChunkOutOfRange` does not say which group failed. `CheckDigitMismatch` does not give the expected digit.
- Other positions and counts describe the text's form, not its digits.

**Layout.** All agree with the SDK and with Matter Core 1.0 Tables 34-40:

- QR field order and widths: `SetupPayload.h:39-46`, `QRCodeSetupPayloadParser.cpp:333-380`; least significant bit first: `:43-65`.
- Manual code: `SetupPayload.h:50-68`, `ManualSetupPayloadParser.cpp:97-199`. The SDK masks oversized digit groups; this crate rejects them, as Tables 39 and 40 imply.
- Base-38: `Base38.h:32-35`, `Base38Decode.cpp:98-159`, overflow rejection at 152-156.
- Discovery bits by SDK release (v1.3, v1.4, v1.5, v1.6) confirmed at each tag.

**Verhoeff.** `MULTIPLY` equals `Verhoeff10.cpp:31-35` and the D5 group law in all 100 entries. `PERMUTE` row 1 equals `Verhoeff10.cpp:37`; rows 2-7 were recomputed from it, and an eighth step gives the identity. All four walks in the comments (236, 34970112332, 24129507533, 641295075345367145262) were redone and are correct.

**`src/test_support.rs`.** The `#[path]` values resolve from `tests/` and from `fuzz/fuzz_targets/`. `pub(crate)` is sufficient in each including crate, `std::` paths work in all three contexts, and `#![allow(dead_code)]` covers unused items. It shares no code with the decoder. It does repeat two assumptions, the field order and permutation row 1, so round trips alone would not reveal an error there. The SDK vectors do.

**Severity and policy.** VID 0 is accepted by the SDK and reported as Medium. PID 0 is a defect only with a VID, as in `SetupPayload.cpp:114` and §2.5.3. Test VIDs are High in production and silent in development. The maximum of nine findings per payload is correct.

**Redaction tests.** By reading, a derived `Debug` on `Passcode` would fail them in decimal, and a hexadecimal value or the code text would fail too. Byte lists are covered since this review.

## Open

1. For a QR version other than 0, the getters and `Debug` return fields at their version 0 positions. A future layout could hold passcode bits there. No such version is defined. Coordinator decision: omit those fields from `Debug`, or return an error for unknown versions. Recorded in the specification.
2. The redaction tests cannot detect a leak of a single digit or character. They also search for the low passcode half only zero-padded to five digits, which matters for the fixtures where it is shorter (549, 3340); the main fixture has five digits.
3. Only Matter Core 1.0 was available. Later rule changes are unverified.
4. The `libfuzzer-sys` licence remains UNVERIFIED (fuzz package only).

Compile confidence (estimate): **high**.
