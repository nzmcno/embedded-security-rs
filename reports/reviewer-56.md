# Report reviewer-56 — wmbus-metadata

Date: 2026-12-23. Static review by reading. Nothing was compiled, run or tested; no state-changing git commands.
Shell use besides reading: `pdftotext` and `pdftoppm` on public PDFs outside the repository, and `perl` text
replacements on the assigned files.

## Sources

OMS Vol. 2 issue 5.0.1 (§2.2, §5.2.4, §7.2, §9), Annex F release C (§F.3), Annex N release E; ST AN4772 Rev 1
§5.2; CRC catalogue. Not read: EN 13757-3, -4 and -7.

## Compile check

No definite compile error found, also with `pseudonymize`.

## Errors fixed

| Place | Issue | Fix |
|---|---|---|
| `src/report.rs`, `visible_authentication` | a last fragment without a code was `Absent`; in mode 10 the tag is there (Annex N.5.5) | `NotVisible` |
| `src/report.rs`, `judge_tls` | one byte 23 was enough for "encrypted with authentication" | protocol type 1, major version 3 and record lengths must fit; a record that goes on in another fragment is `EncryptedAuthenticationNotVisible` |
| `src/report.rs`, `judge_encrypted` | modes 5 and 7 with a length that CBC cannot give were called encrypted, with a Low finding | `Unknown(Contradiction)` |
| `src/tracker.rs`, `src/tpl.rs` | message counters of different keys were compared (OMS §9.3.1: one counter per key), so false `MessageCounterDecreased` | two counters per meter, chosen by key number |
| README, specification, code comments | "often a rule" for clear service data; Table 42 forbids it for most selections and time settings | corrected |
| README | own meters only, dropping neighbours' frames, tokens as personal data, findings of an ordinary home | added |
| `THIRD_PARTY_NOTICES.md` | transitive crates only by reference to another package | listed |
| README, specification | tracker entry about 130 bytes | about 112 (estimate, after the change) |

Tests: 3 added (format B frame written out with a CRC by hand, mode 13 records, counters per key; 1 unit, 1 in
`frames.rs`, 1 in `over_time.rs`), 3 extended.

## Confirmed

- Format B: no CRC behind the address, first CRC after 126 bytes, L counts the CRCs (AN4772 Tables 6 to 8). One
  tutorial (rfwireless-world.com) shows a CRC behind the address; its own length L − 12 contradicts that.
- CRC: catalogue entry, check value C2B7, and one CRC of Annex N.2.1 calculated by hand, including byte order.
- Nine telegrams of Annex N traced; table in `docs/validation.md`. One showed the error with the last fragment.
- 15 blocks mean "all" in modes 5 and 7 (§7.2.4.3, §7.2.4.4). In mode 4 it is an assumption without effect: 15
  blocks are 240 bytes, and one frame has room for at most 241.
- Mode 10: bit 13, tag size and key version bit as in Tables 22 and 23. Modes 1, 8 and 9 are `Unknown`.
- CI entries of Table 1 and C fields of Tables 15 and 16 are right.
- No address, session number or counter in `Debug`, `Display`, errors or findings.

## Open

- Clear selections and time settings give only an Info finding.
- Modes 2 and 3: extent unknown, but ranked above "partial".
- A third key replaces the first counter without a finding.
- Frames of a wired meter without a long header count for the adapter.
- Second-hand CI fields (69 to 6B, 73, 78, 79, 7B, 8D, 8F, A0 to B7). Wrong direction: `DirectionConflict`, not
  tracked. Wrong header kind: data read as a security mode.
- Annex F examples not traced. Sizes and daily findings are estimates.
- Licence fields of `block-buffer`, `crypto-common` and `cpufeatures` were read for newer versions than used.
