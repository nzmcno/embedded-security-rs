# Specification: embedded-sec-binary-regions

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED |
| Validation | NOT_RUN |
| Owner | agent-18 |

## Problem

Offline analysis of firmware images, flash dumps and other binary artifacts
repeatedly needs the same read-only bookkeeping: "this image declares regions
A, B and C — are they inside the image, do they overlap, are they aligned,
what is not covered, and which region does offset X belong to?". Doing this
with ad-hoc `offset + len` arithmetic is a recurring source of integer
overflow and truncation bugs, especially on 32-bit targets such as Xtensa
(ESP32-S3), where `usize` is 32 bits but image offsets are naturally `u64`.
A second recurring need is finding runs of a fill byte (erased flash `0xFF`,
zero padding `0x00`) in a stream without holding the whole image in RAM.

## Non-goals

- No parsing of any specific container format (ESP-IDF partition tables, ELF,
  UF2 ...). Callers supply regions; other packages parse formats.
- No mutation of images, no carving/extraction to files, no writing.
- No interval tree or heap-backed collections; capacities are fixed.
- No entropy or file-type classification (owned by `entropy-estimate` and
  `file-signatures`; independent of this package).

## Evidence of gap

Checked 2026-12-19 via `https://crates.io/api/v1/crates?q=<terms>` (terms:
`memory region`, `binary region`, `range overlap`, `rangemap`) and the
repositories below. Negative search results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| rangemap | 1.10.0 | https://crates.io/crates/rangemap , https://github.com/jeffparsons/rangemap | Range map/set over `BTreeMap` | `#![no_std]` but `extern crate alloc` unconditionally (src/lib.rs, main, lines 171-172): heap-backed; no validation report (out-of-bounds, gaps, alignment), no image slicing helper | MIT/Apache-2.0 |
| range-overlap | 0.0.1 | https://crates.io/crates/range-overlap | Classifies how two ranges overlap | Only pairwise overlap; no region list validation, no gaps, no fill scanning; 0.0.1 maturity | MIT OR Apache-2.0 |
| nclist / nodit / discrete_range_map | various | https://crates.io/crates/nodit | Interval collections | Allocation-based (BTreeMap/Vec); general data structures, not firmware-image validation | various (not inspected) |
| device_tree_blob | 0.2.0 | https://crates.io/crates/device_tree_blob | Parses FDT memory regions | Format-specific; no generic validation | not inspected |

Gap: no crate found that offers allocation-free, overflow-checked region
validation against an image length (bounds, overlaps, gaps, alignment, order)
plus a `u64`→`usize`-safe slicing helper and a streaming fill-run scanner.

## Public API (sketch)

```rust,ignore
pub struct Label;                       // ASCII [A-Za-z0-9._-]{0,16}
pub enum RegionKind { Unknown, Header, Code, Data, Metadata, Padding, Fill,
                      Signature, Partition, Other(u8) }
pub struct Region;                      // offset: u64, len: u64, kind, label, align: u32
impl Region {
    pub const fn new(offset: u64, len: u64, kind: RegionKind) -> Result<Self, Error>;
    pub fn with_label(self, Label) -> Self;
    pub fn with_alignment(self, align: u32) -> Result<Self, Error>;
    pub const fn offset/len/end/is_empty/kind/label/alignment;
    pub const fn last(&self) -> Option<u64>;
    pub const fn contains_offset(&self, u64) -> bool;
    pub const fn contains_region(&self, &Region) -> bool;
    pub const fn overlaps(&self, &Region) -> bool;
    pub const fn is_adjacent_to(&self, &Region) -> bool;
    pub fn intersection(&self, &Region) -> Option<(u64, u64)>;
    pub const fn is_aligned(&self) -> bool;
    pub fn slice<'a>(&self, image: &'a [u8]) -> Option<&'a [u8]>;
}
pub fn slice_range(image: &[u8], offset: u64, len: u64) -> Option<&[u8]>;

pub struct ValidationPolicy { require_sorted, allow_overlap, allow_empty, report_gaps, max_regions }
pub enum Finding { OutOfBounds{..}, Misaligned{..}, Empty{..}, Unsorted{..},
                   Overlap{..}, Gap{..} }
pub struct ValidationSummary { written, total, truncated }
pub fn validate_regions(regions: &[Region], image_len: u64, &ValidationPolicy,
                        out: &mut [Finding]) -> Result<ValidationSummary, Error>;

pub struct RegionMap<const N: usize>;   // sorted, non-overlapping, non-empty
impl RegionMap<N> { new, insert, remove, find, get, as_slice, iter, len, clear }

pub struct RegionSink<'a>;              // caller slice + dropped counter
pub struct FillRunScanner;              // streaming, chunked
impl FillRunScanner { new(fill, min_len), with_base_offset, feed(chunk, &mut sink), finish(&mut sink) }
pub fn scan_fill_runs(image, fill, min_len, out: &mut [Region]) -> Result<RunScanSummary, Error>;
```

## Input/output formats

Inputs are borrowed slices (`&[Region]`, `&[u8]`) and `u64` lengths/offsets.
Outputs are written into caller slices (`&mut [Finding]`, `&mut [Region]`)
with an explicit count of written and dropped items. Regions are half-open
`[offset, offset + len)`.

## Invariants

- `Region::offset() + Region::len()` never overflows `u64` (checked at
  construction); `end()` is therefore infallible.
- Alignment is a non-zero `u32`; `1` means "no requirement".
- Empty regions never overlap, are never adjacent and contain no offset.
- `RegionMap` entries are non-empty, sorted by offset and pairwise
  non-overlapping; lookup is a binary search.
- `FillRunScanner` emits each maximal run of `fill` bytes of length
  `>= min_len` exactly once, independent of chunk boundaries.
- No function panics on any input; all `u64`→`usize` conversions are checked.

## Resource limits

- `Region`: ~48 bytes (estimate). `RegionMap<N>`: `48 * N + 8` bytes (estimate).
- `validate_regions`: O(n²) comparisons for overlap and gap detection,
  bounded by `ValidationPolicy::max_regions` (default 256 → ≤ ~65k pair checks).
- `FillRunScanner`: ~40 bytes state, O(n) per byte fed.
- No heap, no recursion.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`OffsetOverflow`, `InvalidAlignment`, `InvalidLabel`, `CapacityExceeded`,
`Overlap`, `EmptyRegion`, `TooManyRegions`, `InvalidMinLength`.
Validation problems are *findings*, not errors.

## Dependencies / features

No dependencies. Features `alloc`/`std` reserved (no extra API in 0.1.0).
Dev: `proptest = "1"`.

## Licensing rationale

Independently authored from first principles; no third-party code. MIT OR Apache-2.0.

## Threat model

Region lists may be derived from untrusted images (e.g. a parsed header with
attacker-chosen offsets/lengths near `u64::MAX`). Risks: integer overflow →
wrong bounds, truncation on 32-bit `usize`, quadratic blow-up, output buffer
overflow. Mitigations: checked arithmetic, `try_from` conversions,
`max_regions` limit, bounded output with explicit truncation flag.

## Synthetic examples

Image of 0x1000 bytes; regions header `[0,0x20)`, code `[0x20,0x800)`, data
`[0x900,0x1100)`: findings → `OutOfBounds` (data), `Gap [0x800,0x900)`.
Fill scan of `[0x11, 0xFF×8, 0x22]` with min 4 → one run `[1,9)`.

## Acceptance cases

- `Region::new(u64::MAX, 1, _)` → `OffsetOverflow`; `Region::new(u64::MAX, 0, _)` ok.
- `slice` returns `None` for offsets above `usize::MAX` and past image end.
- Overlap pairs reported with intersection; gaps reported for unsorted lists.
- Output truncation sets `truncated` and keeps counting `total`.
- RegionMap rejects overlaps, empties, and capacity overflow; `find` at
  boundaries (start, end-1, end).
- Fill runs spanning chunk boundaries, runs at stream start/end, runs shorter
  than `min_len`, sink overflow counted as dropped.

## Validation status

NOT_RUN.
