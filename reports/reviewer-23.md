# reviewer-23: independent static review (2026-12-19)

Method: static reading only. No cargo, rustc, tests, examples or scripts were run. No
state-changing git commands were used. Validation status stays NOT_RUN. Compile
confidence is an estimate, not a compilation result. Specification reference: Bluetooth
Core v5.4 Vol 3 Part H, public HTML. Through the fetch tool, the HTML confirms the
orientation of Tables 2.6, 2.7 and 2.8 (Initiator columns, Responder rows), every cell
of Tables 2.6 and 2.7, the Table 2.8 row for Responder DisplayOnly, the IO capability
values and the 7..=16 key size range.

Coordinator note: in const/static initialisers `&b"x"[..]` does not compile, while
`b"x" as &[u8]` does. This crate has no such initialiser, and none of my edits touch one.

## embedded-sec-ble-pairing-audit

Files read: `Cargo.toml`, `README.md`, `CHANGELOG.md`, `AGENTS.md`, `THIRD_PARTY_NOTICES.md`,
`docs/{design,validation}.md`, `src/{lib,error,pdu,model,session,policy,assess}.rs`,
`tests/{public_api,parse_pdu,association_tables,proptest_never_panics}.rs`,
`examples/assess_exchange.rs`, `fuzz/Cargo.toml`, `fuzz/fuzz_targets/smp_session.rs`.

| Location | Issue | Status |
|---|---|---|
| `tests/proptest_never_panics.rs:21` | `match parse_pdu(..) { Ok(pdu) => {..} Err(_) => {} }` triggers `clippy::single_match`, which fails the documented `clippy … -D warnings` step. It does not stop compilation. | Fixed: changed to `if let Ok(pdu) = …` |
| `tests/public_api.rs` `run(&[(I2R, &req(..)), (R2I, &[0x0C; 65]), …])` (author-flagged) | The expected type `&[(Direction, &[u8])]` reaches the array (`check_expr_array` element hint) and then each tuple field (`check_expr_tuple` coerces fields), so `&[u8; N]` → `&[u8]` coerces per element even though the elements have mixed lengths. The example and `boundary_key_sizes` declare the element type explicitly. | No issue |
| `src/{model,session,assess}.rs` unit tests `use super::*` (author-flagged) | The glob import brings in the parent's private `use` items (`Command`, `KeyDistribution`, `AuthReq`, `FailureReason`, `KeypressType`, `SmpPdu`, …). Every name used in a test resolves through the glob or through an explicit `use crate::…`. | No issue |
| `src/session.rs:107` `1u16 << (self as u16)` (author-flagged) | A cast of a fieldless enum in a const fn. `#[non_exhaustive]` does not restrict this inside the defining crate. The discriminants run from 0 to 11, so there is no shift overflow. | No issue |
| `src/pdu.rs` `parse_pdu` | `split_first` plus `first_chunk::<6>()` (stable since 1.77) and an exact length check before decoding: no input-derived indexing. | No issue |
| `src/pdu.rs` codes, lengths and bits | Codes 0x01–0x0E, reserved 0x00 and 0x0F–0xFF. Lengths: Req/Rsp 7; Confirm, Random, EncInfo, IdInfo, SignInfo and DHKey Check 17; Central Identification 11 (EDIV 2 + Rand 8); Identity Address Information 8; Public Key 65; Failed, SecReq and Keypress 2. AuthReq bits 0–1, 2, 3, 4 and 5, with 6–7 reserved. Key distribution bits 0–3, with 4–7 reserved. Failure reasons 0x01–0x0F, including 0x0F Key Rejected. Keypress types 0–4. OOB flag 0 and 1. | Verified |
| `src/model.rs` `map_io_capabilities` / `tests/association_tables.rs` | All 25 × {legacy, SC} cells rederived by hand: R=DisplayOnly → JW,JW,RD,JW,RD; R=DisplayYesNo → JW, JW/NC, RD, JW, RD/NC; R=KeyboardOnly → ID,ID,BI,JW,ID; R=NoIO → all JW; R=KeyboardDisplay → ID, ID/NC, RD, JW, ID/NC. Code, test tables and the end-to-end levels (JW → 2, PE/NC → 3 legacy / 4 SC with 16 octets) agree. The match is exhaustive given the earlier `Reserved` and `NoInputNoOutput` arms. | Verified (only the R=DisplayOnly row compared with the HTML; see Open) |
| `src/model.rs` Table 2.6 / 2.7 tests | All 32 cases recomputed: legacy uses OOB only when both have it, SC when either does, and then any MITM means IO capabilities. They match the published tables, with initiator columns and responder rows. | Verified |
| `src/model.rs` `SecurityLevel::from_pairing` | L4 = SC + authenticated + 16 octets; L3 = authenticated; L2 = unauthenticated; None outside 7..=16 (Part C §10.2.1). | Verified |
| `src/session.rs` tests | Recomputed: CTKD with response keys 0x0A under SC (EncKey cleared, LinkKey on both sides, CT2 on both → h7); legacy clears LinkKey; observed key kinds 0x01 and 0x06; anomaly count 4; Security Request unmet (MITM missing); keypress with both inputting (KO/KO legacy); malformed plus reserved count 2. | Verified |
| `src/assess.rs` and `tests/public_api.rs` | Recomputed: finding order and codes (legacy JW → LEGACY, JW, LEVEL-BELOW); capacity 1 → 4 emitted and 3 dropped; key sizes 6/7/15/16/17/17+17; failure reasons 0x00–0x11 with reserved for 0x00 and 0x10–0x11; reserved bits per field (0xC0, 0x10, 0x20, OOB 0x05, Bonding_Flags 0b11); 13 PDUs in the full SC exchange. | Verified |
| Key-material isolation | `Withheld { command, len }` and `Reserved { code, len }` hold no data octets. `Error` holds only the code and lengths. The session stores key kinds only. Derived `Debug` and `Display` print names and lengths only. There is no serde feature. The `size_of::<SmpPdu>() <= 16` assertion holds: 16 on 64-bit (tag + Command + usize), about 12 on 32-bit. | Verified |
| `tests/parse_pdu.rs` Withheld Debug check | The Debug strings for all 9 withheld kinds and their lengths (17, 11, 8, 65) contain neither "165" nor "A5"/"a5". | Verified |
| `fuzz/fuzz_targets/smp_session.rs` | `split_at(len.min(tail.len()))` cannot panic. Each record consumes at least one byte, so `records <= data.len()`. `#![no_main]` before the `//!` inner doc comment is valid. | No issue |
| Docs | The README notice, NOT_RUN status, finding table (21 codes, matching `FindingKind`), API names, THIRD_PARTY_NOTICES (proptest, libfuzzer-sys) and the no-runtime-dependencies statement all match the code. | Verified |
| Open | A one-sided invalid max key size (17 against 16) still yields Level 4, with `SMP-KEY-SIZE-INVALID` reported separately. This is the design's own open question. | Open (documented) |
| Open | Table 2.8 rows other than Responder DisplayOnly were checked against my own reading of the spec. The fetched HTML text did not keep their cell positions. Before relying on the table tests, confirm them against the rendered table. | Open |

Definite errors fixed: 1 (a clippy `-D warnings` failure; there were no compile errors).
Compile errors found: 0.
Compile confidence (estimate, not a compilation result): high.
