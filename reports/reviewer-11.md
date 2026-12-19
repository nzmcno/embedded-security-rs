# Report reviewer-11 (independent static review)

Date: 2026-12-19. Method: reading only. Nothing was compiled, formatted, tested or executed; Validation stays NOT_RUN. Confidence figures are estimates, not compilation results.

Scope: `crates/embedded-sec-ndef-inspect`, `crates/embedded-sec-rfid-format-inspect`. All files in `src/`, `tests/`, `examples/`, `fuzz/`, plus `Cargo.toml`, `README.md`, `docs/`, `THIRD_PARTY_NOTICES.md` were read.

## embedded-sec-ndef-inspect

| Location | Issue | Status |
|---|---|---|
| `src/tlv.rs` ~l.257, ~l.286 (`ControlTlv` docs), ~l.394 (test comment) | The Lock Control page-control high nibble was described as "bytes locked per lock bit". Per the Type 2 Tag spec, it is the base-2 exponent: one lock bit locks `2^n` bytes. The test comment said "0x44: 4 bytes/lock bit". | FIXED (doc/comment only; no API or assertion change). CHANGELOG updated. |
| `src/tlv.rs` `TlvIter` | A 3-octet length whose value is below 0xFF is accepted. This is lenient but not unsafe. | OPEN (note) |
| `src/tlv.rs` `ControlTlv::size` | Raw value only. Lock Control `size = 0` meaning 256 bits is not interpreted. | OPEN (note) |

Checked and OK:
- Header masks MB/ME/CF/SR/IL/TNF and TNF 0–7.
- URI prefix table: all 36 entries 0x00–0x23 match the RTD, and 0x24 and above are reserved.
- TLV tags 0x00/0x01/0x02/0x03/0xFD/0xFE, plus the `0xFF hi lo` length form with 0xFFFF rejected.
- Message rules: MB/ME, chunk continuation, TNF Empty/Unknown/Unchanged, and trailing bytes.
- MSRV APIs: `split_first_chunk`/`first_chunk` 1.77, `split_at_checked`/`trim_ascii` 1.80.
- Byte-string patterns on `&[u8]`, and `[None; N]` in `const fn` (Copy is satisfied).
- `Ctx` lifetimes and borrows, and the one-level Smart Poster depth bound.
- Derives needed by `assert_eq!`, and `#[non_exhaustive]` usage from integration tests.
- proptest strategies, both fuzz targets, and the ignored doc tests.

Every fixture and expected finding set in `tests/assess.rs` and the unit tests was re-derived by hand.

Compile confidence (estimate): high.

## embedded-sec-rfid-format-inspect

No definite errors found.

| Location | Issue | Status |
|---|---|---|
| `src/family.rs` `relies_on_legacy_proprietary_crypto` | `MifarePlusSl2` is not flagged. From recollection, SL2 data exchange may still rely on the legacy cipher. This is unverified. | OPEN (policy decision; not changed) |
| `docs/design.md` open questions | UID first-byte table, FSCI 9..=12 and SAK 0x19/0x10/0x11 are not verified against licensed texts. | OPEN (pre-existing) |

Scope check: no cloning, emulation, key recovery or attack details.
- The crate only decodes caller-supplied ATQA, SAK, UID, BCC and ATS.
- The legacy-crypto finding is a posture advisory. It names no weakness, key, command or procedure.
- `computed_bcc` and `uid_from_cascade_levels` check and interpret received data. They do not generate frames.
- README, SECURITY.md and AGENTS.md state these exclusions explicitly.

Checked and OK:
- `mod assess` and `fn assess` live in different namespaces.
- `const fn` bodies, let-else with a `mut` binding, `<[u8]>::len`, and Copy for the array repeats.
- `TypeAObservation` borrow lifetimes in tests and fuzz.
- Redacting `Debug` on `Uid`, `CascadeLevel`, `TypeAObservation` and `Ats`.

Values re-derived by hand:
- BCC values 9F, 04 and D4.
- FWT/SFGT of 302, 4833, 4 949 031 and 604 µs.
- The FSC table.
- ATQA fields for 0x0344, 0x1024 and 0x00C0.
- TA1 rates.
- Every expected finding set and count in `tests/assess.rs`, including the leak-check needles.

Compile confidence (estimate): high.
