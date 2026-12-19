# Report agent-16

Date: 2026-12-19. Capabilities: `ndef-inspect`, `rfid-format-inspect` (P1).
Validation: **NOT_RUN** — nothing was compiled, executed or tested (authoring-only phase).

## Research summary

Queries (crates.io API, generic User-Agent): `ndef`, `nfc ndef`, `ndef no_std`, `nfc`,
`iso14443`, `iso 14443`, `mifare`, `rfid`, `atqa sak`. Sources checked on docs.rs source
views. Negative results are not proof of absence.

| Crate | Version | License | no_std evidence | Why not reused |
|---|---|---|---|---|
| ndef | 0.7.0 | GPL-3.0-or-later | `#![no_std]` in lib.rs | copyleft; no policy layer |
| nfc-forum-tags | 0.3.1 | GPL-3.0-or-later | `#![no_std]` | copyleft |
| ndef-rs | 0.2.3 | MIT | none (`std::result::Result`) | std-only |
| nanondef | 0.0.1 | MIT (license-file) | `cfg_attr(not(feature="std"), no_std)`, default std | pre-release, heavy mandatory deps, no structural errors/findings |
| iso14443 | 0.3.1 | GPL-3.0-or-later | `#![no_std]` | copyleft protocol stack incl. emulation |
| nfctap-core | 0.2.2 | MIT OR Apache-2.0 | `#![no_std]` | PC/SC ATR, not 14443-4 ATS/ATQA/SAK |
| mfrc522 / esp-hal-mfrc522 / st25r3916 | 0.8.0 / 0.4.1 / 0.1.0 | permissive | drivers | produce inputs, no analysis |

Only metadata, feature lists and `lib.rs` headers / module lists of GPL crates were viewed;
no implementation code was read or copied.

## Static self-review (every authored file re-read as reviewer/compiler)

Fixed during review:

1. `Error::PayloadTooLarge` originally carried a record index that `parse_record` cannot
   know; changed to `{ offset }` (code, tests, spec).
2. ndef integration test helper relied on unsized coercion inside tuple array literals
   (`&[(u8, &[u8], &[u8])]` with `&[u8; N]`/`&Vec<u8>` elements) — replaced with a
   builder taking `&[u8]` function arguments (definite coercion sites). A regex rewrite
   mangled one test; repaired and re-read.
3. `Option<&[u8; N]>` assigned to `Option<&[u8]>` fields in rfid tests → `Some(&ats[..])`.
4. `take_interface_byte`: copy the inner `&'a [u8]` out explicitly before `split_first`
   so the tail lifetime is unambiguous; same pattern in the rfid fuzz harness.
5. Rustdoc link `crate::assess` is both module and function → `fn@crate::assess`.
6. `map_or(false, ..)` → `is_some_and` (clippy `unnecessary_map_or`).
7. Checked non-test code for `unwrap/expect/indexing/panic/as` casts: only masked casts
   (`& 0x1F as u8`, `len as usize` with len ≤ 10) and guarded subtraction remain.
8. MSRV 1.81 check: uses `split_at_checked` (1.80), `trim_ascii` (1.80), `first_chunk` /
   `split_first_chunk` (1.77), `is_some_and` (1.70), `core::error::Error` (1.81); no
   let-chains, no `is_none_or`, no `use<>`.
9. `#[non_exhaustive]` structs (`Limits`, `NdefPolicy`, `TypeAObservation`, …) are only
   constructed inside their crate; external tests use `new()` + field assignment.

## Assumptions / unresolved

- NFC Forum and ISO/IEC specs are member/paid documents: structures are paraphrased from
  public descriptions and memory; items to verify against licensed copies are listed in
  each `docs/design.md` "Open questions" (empty Text language code; single-size UID
  first-byte table; `CascadeTagInFinalLevel` for double/triple; FSCI 9–12; AN10833 SAK
  values 0x19, 0x10/0x11, 0x28/0x38).
- ATQA byte order varies by reader; both `from_u16` and `from_wire` provided.
- Chunked NDEF payloads are validated but not reassembled; Handover records not walked,
  so WSC tokens inside Handover Select are not flagged.
- `libfuzzer-sys` license files not inspected (metadata only).
- Root workspace `members = ["crates/*"]` will pick up both packages; `fuzz/` dirs carry
  their own empty `[workspace]`.
