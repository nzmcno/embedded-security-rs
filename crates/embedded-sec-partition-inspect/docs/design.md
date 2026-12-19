# Design

## Problem

Validate a supplied ESP-IDF binary partition table and report configuration problems as
typed findings, without allocation. Full specification:
`../../specifications/partition-inspect.md`.

## Non-goals

CSV parsing, table generation, flash access, partition content parsing, signed-table
verification.

## Evidence of gap (links, date checked)

Checked 2026-12-19 by reading published crate sources (not built):

- `esp-idf-part` 0.7.0 (https://crates.io/crates/esp-idf-part): std (`Vec`, `String`,
  serde, strum, thiserror unconditional), edition 2024, `rust-version` 1.85.
  MIT OR Apache-2.0.
- `esp-partition-table` 0.1.3 (https://crates.io/crates/esp-partition-table): `no_std`
  reader/writer; returns errors for types 0x02/0x03 and unknown subtypes; label via
  `unsafe { from_utf8_unchecked }`; no overlap/flash-size/duplicate/otadata analysis;
  last release 2025-02-04. MIT OR Apache-2.0.
- `esp-bootloader-esp-idf` 0.7.0: device-side reader bound to esp-hal, coarse
  `Error::Invalid`, uses Rust 1.88 `as_chunks`.

Wrapping `esp-partition-table` would drop valid modern entries, so an independent
decoder (~150 lines) plus the missing policy layer is created. Negative search results
are not proof of absence.

## Public API

- `parse_table(&[u8]) -> Result<PartitionTable<'_>, Error>`
- `PartitionTable`: `entries()` (lazy `Entries` iterator), `len`, `is_empty`,
  `md5_stored`, `md5_covered_bytes`, `md5_padding_ok`, `entries_after_md5`,
  `unchecked_md5_status`, `check_md5_with`, `verify_md5` (`md5`).
- `PartitionEntry` (`parse`, `end`, `is_encrypted`, `is_readonly`, `unknown_flags`,
  `required_offset_alignment`, `overlaps`), `Label` (`as_str`, `name_bytes`,
  `is_nul_terminated`).
- `PartitionType`, `Subtype` and per-type subtype enums with `Unknown`/`Custom`/`Raw`.
- `InspectPolicy` (`new`, `with_flash_size`, `with_table_offset`, `with_required_md5`),
  `inspect(table, policy, md5_status, sink) -> usize`, `Finding`, `Severity`,
  `FindingList<N>`.

Design choices: lazy entry decoding keeps the view tiny (no 95-entry array on the
stack); a sink closure lets the caller choose finding storage; MD5 status is passed in so
`inspect` works with ROM/hardware MD5 and without the `md5` feature. Finding order is
deterministic: per-entry checks in slot order, then pairs, then layout, then MD5.

## Input/output formats

See the specification (32-byte LE entries, magic 0x50AA, MD5 record 0xEBEB with 14
bytes 0xFF and the digest of all preceding slots, end marker FF FF FF FF).

## Invariants

No panics; at most 96 slots examined; u64 range math; code points round-trip.

## Resource limits (estimates)

See README. No heap; O(n²) with n <= 95.

## Error model

`Error`: `InvalidMagic{slot,magic}`, `DuplicateMd5{slot}`, `MissingTerminator`,
`Truncated`. `LabelError` for label text. Everything else is a `Finding`.

## Dependencies and features

Optional `md-5 = "0.10.6"` (`default-features = false`); 0.11 needs Rust 1.85.
No dependency on other packages in this repository.

## Threat model

Crafted or corrupted tables: OOB reads, overflow, unbounded loops and label text
injection are addressed. MD5 detects accidental corruption only.

## Open questions

- Whether entries after the MD5 record should be a structural error (the bootloader
  accepts them; reported as Medium finding here).
- Secure-boot-v1 64 KiB app size alignment could become a policy option.
- TEE-related subtypes in newer ESP-IDF releases are reported as Unknown until added.
