# Design

## Problem

Firmware/dump analysis repeatedly validates declared regions against an image
and looks up which region an offset belongs to. Hand-written `offset + len`
checks overflow, and `u64 as usize` silently truncates on 32-bit targets such
as ESP32-S3 (Xtensa). Erased-flash detection must work on streamed chunks.

## Non-goals

No container format parsing, no writing/carving, no entropy or file-type
classification (separate packages `entropy-estimate`, `file-signatures`; no
dependency on them).

## Evidence of gap (links, date checked)

2026-12-19, see `../../../specifications/binary-regions.md`:
rangemap 1.10.0 (https://github.com/jeffparsons/rangemap — `extern crate alloc`
unconditional, src/lib.rs lines 171-172), range-overlap 0.0.1
(https://crates.io/crates/range-overlap), nodit/nclist (alloc-based). Negative
search results are not proof of absence.

## Public API

- `Region` (private fields; invariant `offset + len <= u64::MAX`; alignment ≥ 1)
  with `new`, `with_label`, `with_kind`, `with_alignment`, `end`, `last`,
  `contains_offset`, `contains_region`, `overlaps`, `is_adjacent_to`,
  `intersection`, `is_aligned`, `fits_in`, `slice`; `Region::ZERO`.
- `slice_range(image, offset, len) -> Option<&[u8]>`.
- `Label` (≤ 16 bytes `[A-Za-z0-9._-]`), `RegionKind` (`#[non_exhaustive]`,
  `Other(u8)` for caller codes).
- `validate_regions(&[Region], image_len, &ValidationPolicy, &mut [Finding])
  -> Result<ValidationSummary, Error>`.
- `RegionMap<const N>`: `insert`, `remove`, `clear`, `find`, `find_index`,
  `get`, `as_slice`, `iter`.
- `FillRunScanner` + `RegionSink`; `scan_fill_runs`.

## Input/output formats

Half-open ranges `[offset, offset + len)` in `u64`. Findings are written into a
caller slice; `ValidationSummary { written, total }` exposes truncation.

## Invariants

- `Region::end()` never overflows; empty regions never overlap/touch.
- Findings order: per-region (OOB, misaligned, empty, unsorted), overlap pairs
  `(i<j)`, gaps by ascending offset.
- Gap sweep terminates in ≤ 2n + 1 iterations (proof in `validate.rs`); an
  explicit `2n + 2` iteration bound is enforced anyway.
- `RegionMap` stays sorted and non-overlapping: a new region can only collide
  with its predecessor or successor (both are checked).
- Fill runs are reported identically for any chunking (property test).

## Resource limits (estimates)

See README. `validate_regions` performs at most `n(n-1)/2` overlap checks and
`(2n+2)·n` gap-sweep checks.

## Error model

`Error` is `#[non_exhaustive]`, `Copy`, implements `Display` and
`core::error::Error`. Validation results are `Finding`s, not errors.

## Dependencies and features

None at runtime. `alloc`/`std` features are reserved (template consistency).

## Threat model

Region lists may come from untrusted headers. Overflow, truncation, quadratic
blow-up and output overflow are mitigated by checked arithmetic, `try_from`,
`max_regions`, and bounded output with counts.

## Open questions

- Should `RegionMap` offer an overlap-tolerant mode (multi-map)? Not needed yet.
- A sort-based O(n log n) validator would need a caller scratch buffer; add if
  region lists grow beyond a few hundred entries.
