# Specification: embedded-sec-matter-onboarding-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-35 |

## Problem

Device makers print or display a Matter onboarding payload on every product:
a QR code whose text is `MT:` followed by Base-38 content, and an 11- or
21-digit Manual Pairing Code. Manufacturing QA must catch labels that would
fail commissioning or weaken it before units ship: development credentials left
in production (SDK default passcode and discriminator, test Vendor IDs
0xFFF1–0xFFF4), passcodes on the specification's invalid list or out of range,
reserved field values, malformed Base-38 text and wrong check digits.

This package decodes the supplied text, never exposes the passcode, and reports
typed findings with stable codes under an explicit production / development
policy. It performs no radio or network I/O and does not commission anything.

## Non-goals

- Commissioning, PASE, SPAKE2+ verifier generation, BLE/DNS-SD discovery.
- Generating onboarding payloads. The encoder used by the tests lives in a
  test-only module and is not part of the API.
- A public Base-38 decoder. The decoded bytes contain the passcode, so such a
  function would be a reveal function under another name.
- Any function that compares the passcode with a caller-supplied value, and any
  QR-versus-manual-code comparison. Both answer "is it this one?", and the
  passcode has fewer than 10^8 values, so a loop over either recovers it.
- Parsing the optional TLV data. Only presence, length and a framing check
  (first byte `0x15`, last byte `0x18`) are reported.
- Reading QR images; the input is the already-scanned text.
- The SDK's `%`-delimited embedding (`ExtractPayload`), which does not appear in
  the specification text consulted.
- NFC NDEF wrapping (Core §5.1.8) — see `embedded-sec-ndef-inspect` for NDEF.
- Batch uniqueness checks (same passcode on several units); that would need
  storing secrets or keyed hashes.

## Evidence of gap

First checked 2026-12-19/20, repeated 2026-12-23 (crates.io API queries
`rs-matter-pairing`, `matter setup code`, `matter onboarding`, `matter
pairing`, `verhoeff`, `base38`; crate sources downloaded and read, not built).
Negative search results are not proof of absence.

| Crate | Version | URL | License | no_std | What it does | Missing |
|---|---|---|---|---|---|---|
| `rs-matter-pairing` (part of `rs-matter`) | 0.5.1 | https://crates.io/crates/rs-matter-pairing ; https://github.com/project-chip/rs-matter | Apache-2.0 | yes (`src/lib.rs:22`) | `QrPayload::parse` (`src/qr.rs:460`), `parse_pairing_code` (`src/qr.rs:612`), QR generation and rendering | `rust-version = "1.92"` (repo floor 1.81); depends on `rs-matter-crypto`, `rs-matter-tlv`, `rs-matter-utils`, `qrcodegen-no-heap`, `verhoeff`; public `passcode()` getters (`src/qr.rs:555,749`); reserved flow is a hard error (`src/qr.rs:775-783`), reserved discovery bits are truncated (`:489`), padding is ignored (`:494-495`); no audit findings |
| `rs-matter` | 0.5.1 | https://crates.io/crates/rs-matter | Apache-2.0 | yes | Full Matter stack | Same as above; very large for a label audit |
| `matter-commissioning` | 0.11.0 | https://crates.io/crates/matter-commissioning ; https://github.com/phunapps/matter-rust | Apache-2.0 | no `no_std` attribute in `src/lib.rs` | Commissioning state machine; `setup` module parses and encodes both code forms | `rust-version = "1.89"`; `ring`, `rustls-webpki`, `cms` dependencies; public `Passcode::as_u32`; error `Display` prints the passcode (`src/setup/mod.rs:417,422`); no audit findings |
| `matter_setup_code` | 0.1.1 | https://crates.io/crates/matter_setup_code | MIT OR Apache-2.0 | no (`String`/`Vec` API; `thiserror 2`, `deku 0.20`; edition 2024, so Rust ≥ 1.85) | Parse and generate both code forms | Not `no_std`; MSRV above floor; no findings or redaction |
| `verhoeff` | 1.0.0 | https://crates.io/crates/verhoeff | BlueOak-1.0.0 OR MIT OR Apache-2.0 | yes | Verhoeff check digit | Check digit only (about 30 lines); not worth a dependency under the zero-dependency preference |
| `verhoeff-checksum` | 0.1.0 | https://crates.io/crates/verhoeff-checksum | MIT | no `no_std` attribute in `src/lib.rs` | Verhoeff check digit | Same; `String` API |

Decision: **CREATE**. The existing parsers drop or reject exactly the
information an audit needs (reserved flow, reserved discovery bits, padding),
expose the passcode, and need a newer compiler. The decoder here is small and
independently implemented from the specification text.

## Sources

- **[MATTER-1.0]** Matter Specification R1.0, Connectivity Standards Alliance
  Document 22-27349, 2022-09-28 (public mirror
  https://cdn.sparkfun.com/assets/home_page_posts/6/2/4/6/Matter-1.0-Core-Specification.pdf,
  re-read 2026-12-23). Later versions are distributed by CSA through a request
  form that asks for personal data; it was not used. Sections used:
  §2.5.2 Table 1 (Vendor ID allocations), §2.5.3 (Product ID 0),
  §5.1.1.1–§5.1.1.7 (payload elements), §5.1.3.1 Tables 34–37 (packed binary
  structure, discovery bitmask, Base-38), §5.1.4.1 Tables 38–40 (manual pairing
  code), §5.1.5 (TLV), §5.1.6 (concatenation with `*`), §5.1.7.1 (invalid
  passcodes).
- **[SDK]** project-chip/connectedhomeip, tag `v1.6.1.0` (commit
  3bcdd56ba54fb88b2afb4bfef575014671df7aa7), Apache-2.0, read as a cross-check;
  no code copied. Every line number below was re-checked on 2026-12-23:
  - `src/setup_payload/Base38.h:32-35`, `Base38Decode.cpp:98-159`
    (chunk overflow rejection at 152-156), `Base38Encode.cpp:44-95`;
  - `src/setup_payload/SetupPayload.h:39-47` (field widths), `:77`
    (passcode maximum 99999998), `:95-96` (`MT:`, `*`), `:99-108` (discovery
    bits), `:111-116` (flows);
  - `src/setup_payload/SetupPayload.cpp:42-74` (QR validity), `:83-95`
    (invalid passcodes), `:97-117` (VID/PID constraints);
  - `src/setup_payload/QRCodeSetupPayloadParser.cpp:43-65` (LSB-first bit
    reader), `:333-380` (field order; padding must be 0 at 372-377), `:382-416`
    (concatenation);
  - `src/setup_payload/ManualSetupPayloadParser.cpp:97-199` and
    `ManualSetupPayloadParser.h:45-53` (only `-` is stripped);
  - `src/lib/support/verhoeff/Verhoeff10.cpp:31-64`, `Verhoeff.cpp:27-40`;
  - `src/lib/core/CHIPVendorIdentifiers.hpp:48-51,60-63`;
  - `src/include/platform/CHIPDeviceConfig.h:1328` (test passcode), `:1338`
    (test discriminator 0xF00);
  - test vectors: `src/setup_payload/tests/TestHelpers.h:44,47,53-59`,
    `TestQRCode.cpp:165-171,236-254,300-312,520`, `TestManualCode.cpp:86,131`;
    `docs/getting_started/first_example.md:104`;
    `src/setup_payload/python/README.md:11`.
- Discovery bits by SDK release (`SetupPayload.h` at each tag, 2026-12-23):
  bits 0–2 in v1.3.0.0, bit 3 (Wi-Fi PAF) from v1.4.0.0, bit 4 (NFC) from
  v1.5.0.0, bit 5 (Thread) from v1.6.0.0. [MATTER-1.0] Table 36 reserves 3–7.

## Public API (sketch)

```rust,ignore
pub fn parse_qr(text: &str) -> Result<QrPayload, Error>;               // exactly one payload
pub fn parse_qr_payloads(text: &str) -> Result<QrPayloads<'_>, Error>; // '*' concatenation
pub fn parse_manual_code(text: &str) -> Result<ManualCode, Error>;     // '-' and ' ' ignored

pub fn audit_qr<const N: usize>(&QrPayload, &Policy) -> Findings<N>;
pub fn audit_manual<const N: usize>(&ManualCode, &Policy) -> Findings<N>;
pub fn audit_qr_text<const N: usize>(&str, &Policy) -> Findings<N>;
pub fn audit_manual_text<const N: usize>(&str, &Policy) -> Findings<N>;
```

`QrPayload` exposes VID, PID, flow, discovery capabilities, 12-bit
discriminator, padding, TLV length and framing. `ManualCode` exposes the 4-bit
short discriminator and the optional VID and PID. For the passcode both offer
only `passcode_is_disallowed()`, `passcode_is_out_of_range()` and
`passcode_is_sdk_test_default()`, all returning `bool`. `Debug` prints
`<redacted>`. Neither type implements `Display`, `Clone`, `PartialEq` or `Hash`;
the last two would be comparison oracles.

## Input/output formats

- QR text: `MT:` + Base-38 (alphabet `0-9A-Z-.`, 5 characters ↔ 3 bytes, 4 ↔ 2,
  2 ↔ 1, little-endian, least significant character first). Packed structure
  read LSB-first: version 3 bits, VID 16, PID 16, flow 2, discovery 8,
  discriminator 12, passcode 27, padding 4 (= 88 bits / 11 bytes); remaining
  bytes are TLV. `*` separates concatenated payloads. Case-sensitive, no
  whitespace trimming.
- Manual code: 11 or 21 decimal digits after removing `-` (as the SDK does) and
  ` ` (a leniency of this crate). Digit 1 =
  `(VID_PID_PRESENT << 2) | (DISCRIMINATOR >> 10)` (8/9 ⇒ a future version),
  digits 2–6 = `((DISCRIMINATOR & 0x300) << 6) | (PASSCODE & 0x3FFF)`
  (≤ 65535), digits 7–10 = `PASSCODE >> 14` (≤ 8191), digits 11–15 VID,
  16–20 PID (≤ 65535 each), last digit Verhoeff over all preceding digits.
- Output: `Findings<N>` of `Finding { payload_index, severity, kind }`.

## Invariants

- No panics on any input. Every loop is bounded by the input length, which is
  capped (`MAX_QR_TEXT_LEN = 4296`, the QR version 40-L alphanumeric capacity;
  `MAX_MANUAL_TEXT_LEN = 64`).
- The passcode never leaves the payload types. Errors carry positions and
  counts, never an input character, digit, decoded byte or expected check digit.
- QR decoding keeps the 11 fixed bytes plus the first and last TLV byte; the
  whole Base-38 text is still validated.
- QR version ≠ 0 is a decoding error (`UnsupportedQrVersion`), because the layout
  of the other fields is undefined. No payload value is created.

## Finding codes

| Code | Severity | Condition |
|---|---|---|
| `MOB-QR-PADDING` | Medium | padding bits ≠ 0 (Table 35) |
| `MOB-QR-CONCATENATED` | Info | more than one `*`-separated payload (§5.1.6) |
| `MOB-PASSCODE-DISALLOWED` | High | passcode in the §5.1.7.1 list |
| `MOB-PASSCODE-RANGE` | High | passcode > 99999998 (§5.1.1.6) and not in the list |
| `MOB-PASSCODE-TEST` | High (production) / Info (development) | the SDK default test passcode |
| `MOB-DISCRIMINATOR-TEST` | Low (production) / Info (development) | QR discriminator 0xF00. Low because a properly random discriminator is this value once in 4096 units |
| `MOB-VID-TEST` | High, production only | VID 0xFFF1–0xFFF4 |
| `MOB-VID-UNSPECIFIED` | Medium | VID 0 (the SDK accepts it) |
| `MOB-VID-RESERVED` | High | VID 0xFFF5–0xFFFF |
| `MOB-PID-ZERO` | High | PID 0 with VID ≠ 0 |
| `MOB-FLOW-RESERVED` | High | commissioning flow 3 |
| `MOB-DISCOVERY-RESERVED` | Medium | discovery bits outside `Policy::known_discovery` (default: SDK v1.6.1.0, 0x3F) |
| `MOB-DISCOVERY-NONE` | Low | discovery bitmask 0 (own heuristic) |
| `MOB-TLV-PRESENT` | Info | TLV data present (it may hold a serial number) |
| `MOB-TLV-FRAMING` | Low | TLV not framed as an anonymous structure (§5.1.5) |
| `MOB-E-*` | High | the text could not be decoded (`Error::code()`); includes QR version ≠ 0 (§5.1.3.1 Table 35) |

## Resource limits

Estimates, not measurements, on a 32-bit target: `QrPayload` ≈ 24 bytes,
`ManualCode` ≈ 12 bytes, `Finding` ≈ 12–16 bytes, `Findings<N>` ≈ 16·N + 12
bytes. Parsing uses a few small locals (an 11-byte and a 21-byte buffer). Work
is O(input length).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Eq`, `Hash`, `Display`,
`core::error::Error`, stable `code()`): `Empty`, `TooLong`, `MissingPrefix`,
`EmptyPayload`, `Concatenated`, `InvalidBase38Char`, `InvalidBase38Length`,
`Base38ChunkOverflow`, `QrPayloadTooShort`, `UnsupportedQrVersion`, `InvalidManualChar`,
`InvalidManualLength`, `CheckDigitMismatch`, `UnsupportedManualVersion`,
`VidPidFlagMismatch`, `ManualChunkOutOfRange`, `ManualVendorProductOutOfRange`.
Positions are byte offsets into the input.

## Dependencies / features

None at runtime. `alloc`/`std` features exist per repository skeleton and do
not change the API. Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently authored from [MATTER-1.0]; the Apache-2.0 SDK was read to
cross-check behaviour and to cite test vectors by file and line. No SDK or
other crate code was copied or translated. The Verhoeff tables are the
published dihedral-group D5 and permutation tables (mathematical facts); the
tests re-derive the first from the group law, and the rows of the second from
its row 1. MIT OR Apache-2.0.

## Threat model

- Adversarial text (fuzzed QR scans, pasted codes): bounded, panic-free.
- Secret leakage into QA logs or exports through `Debug`, `Display`, errors or
  findings: prevented by design and tested. Residual points:
  - `MOB-PASSCODE-TEST` necessarily says that the passcode equals one publicly
    documented value, and `MOB-PASSCODE-DISALLOWED` that it is one of twelve.
    Neither message contains the digits. `passcode_is_disallowed()` together
    with `passcode_is_out_of_range()` splits the twelve into two (0 and
    99999999) and ten.
  - The caller's input text contains the passcode and must be protected by the
    caller. Internal copies are not zeroized (no `unsafe`, no dependency).
- Mis-audit: findings reflect the cited versions. Later specification revisions
  may add discovery bits (configurable) or change rules.

## Synthetic examples

- `MT:M5L90MP500K64J00000` — VID 12, PID 1, flow 0, Soft-AP, discriminator 128
  (TestHelpers.h:44, hand-decoded): no findings.
- `MT:-24J0AFN00KA0648G00` — VID 0xFFF1, PID 0x8001, on-network,
  discriminator 3840, SDK test passcode (hand-decoded): three test-credential
  findings in production, two at Info in development.
- `34970112332` — short code, short discriminator 15, SDK test passcode.
- `24129507533`, `641295075345367145262` — SDK manual vectors with check
  digits computed by hand (table walks in `src/verhoeff.rs`).

## Acceptance cases

Base-38 known answers and overflow boundaries (`R6`/`S6`, `NE71`/`OE71`,
`PLS18`/`QLS18`), Verhoeff table walks and error-detection properties, field
boundary values with all neighbours clear and all set, every finding code
triggered and not triggered, both policies, every error variant, concatenation
(four SDK payloads, empty segments), TLV framing, a scan of all `Debug` and
`Display` output for the fixture passcode in several encodings, proptest
no-panic and round trip, fuzz target `qr_parser`.

## Validation status

NOT_RUN.
