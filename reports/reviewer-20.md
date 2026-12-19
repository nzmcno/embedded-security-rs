# reviewer-20 — independent static review (2026-12-19)

Method: static reading only. No cargo, rustc, tests, examples or scripts were
run; no state-changing git commands. Validation status of both crates stays
NOT_RUN. Compile confidence figures are estimates, not compilation results.

## embedded-sec-hid-descriptor-inspect

Files read: `Cargo.toml`, `README.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`,
`docs/design.md`, `docs/validation.md`, `src/{lib,error,item,usage,report,finding,inspect}.rs`,
`tests/{inspect,never_panics}.rs`, `tests/fixtures/mod.rs`,
`examples/inspect_report_descriptor.rs`, `fuzz/Cargo.toml`,
`fuzz/fuzz_targets/inspect_descriptor.rs`.

| Location | Issue | Status |
|---|---|---|
| `tests/fixtures/mod.rs:12` `BOOT_KEYBOARD` | Compared byte-for-byte with HID 1.11 Appendix E.6 (usb.org PDF, page 69): identical, 63 bytes; Appendix E.4 `wDescriptorLength` 0x3F confirms the length. Expected totals in `tests/inspect.rs::boot_keyboard_known_answer` (32 items, 7 main items, 1 collection, 64 input bits / 8 bytes, 8 output bits / 1 byte, one Info finding at offset 4) recomputed by hand: correct. | Verified, no change to bytes |
| `tests/fixtures/mod.rs:47` `MOUSE` | Labelled "synthetic, hand-built" but is byte-for-byte HID 1.11 Appendix E.10 (50 bytes, `wItemLength` 0x32 in E.8). Provenance mislabelled. | Fixed (comment + `THIRD_PARTY_NOTICES.md`) |
| `src/lib.rs:13`, `src/error.rs:5` | Intra-doc link `` [`inspect`] `` / `(crate::inspect)` is ambiguous (private module `inspect` and function `inspect` in the crate root); `cargo doc` would warn. | Fixed → `inspect()` |
| `tests/inspect.rs:116` | `let mut last = None;` relies on later inference across a `>` comparison. Should compile; annotated for robustness. | Hardened (`Option<usize>`) |
| `tests/fixtures/mod.rs` `MULTI_REPORT` | Offsets, length 85, 42 items, 10 main items, report bit totals 56/16/504 and 64 feature bytes with ID recomputed. | Verified |
| `src/item.rs` | bSize/bType/bTag decoding, long item 0xFE handling, all Main/Global/Local tag values match HID 1.11 §6.2.2. Truncation `needed`/`available` values in tests recomputed. | Verified |
| `src/inspect.rs` | Borrow patterns (let-else on `get_mut`, two-phase borrows in `self.emit(.., self.depth)`), const array initializers (`Copy` types), checked/saturating arithmetic, bounded stack, fused tokenizer: OK. | No issue |

Definite compile errors: 0. Open issues: `proptest` with `default-features = false, features = ["std"]` assumed sufficient (not verified at resolved version).
Compile confidence (estimate): high.

## embedded-sec-usb-descriptor-audit

Files read: `Cargo.toml`, `README.md`, `CHANGELOG.md`, `THIRD_PARTY_NOTICES.md`,
`docs/design.md`, `docs/validation.md`, `src/{lib,error,speed,descriptor,views,class,policy,rules,finding,audit}.rs`,
`tests/{device,configuration,policy,never_panics}.rs`, `tests/fixtures/mod.rs`,
`examples/audit_descriptors.rs`, `fuzz/Cargo.toml`,
`fuzz/fuzz_targets/audit_descriptors.rs`.

| Location | Issue | Status |
|---|---|---|
| `src/descriptor.rs`, `src/views.rs` | Type codes and lengths (device 18/0x01, config 9/0x02 LE `wTotalLength`, interface 9/0x04, endpoint 7/0x05, IAD 8/0x0B, string 0x03, BOS 5/0x0F) and endpoint address/attribute bit decoding match USB 2.0 ch. 9. `first_chunk` (1.77) within MSRV 1.81. | Verified |
| `src/rules.rs` | Max packet and interval rules match the brief (control FS 8/16/32/64, HS 64; bulk FS ≤ 64 set, HS 512; interrupt FS ≤ 64, HS ≤ 1024 + mult minimums 513/683; iso FS ≤ 1023, HS ≤ 1024; FS interrupt 1–255, HS interrupt/iso 1–16). | Verified |
| `src/class.rs` | HID 0x03 boot keyboard 1/1, MSC 0x08, CDC 0x02/0x0A, DFU 0xFE/0x01. | Verified |
| `src/audit.rs` | Implicit reborrows of `self.findings` into generic `&mut Findings<N>` params, `match *slot` with assignment in arm, shifts bounded to 0..=31, guarded subtraction: OK. | No issue |
| `tests/fixtures/mod.rs` | All fixture lengths/`wTotalLength` (34, 57, 86, 27, 32, 50) and every byte offset patched by tests recomputed; expected findings traced by hand. | Verified |
| `tests/*.rs` | External use of `#[non_exhaustive]` types (field assignment, variant patterns, variant construction) is legal. | No issue |
| `tests/configuration.rs:62` | `let mut last_offset = None;` annotated for robustness. | Hardened |

Definite compile errors: 0. Open issues: proptest feature assumption as above; USB 3.x companion/BOS rules intentionally unchecked (already in design.md).
Compile confidence (estimate): high.
