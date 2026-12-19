# embedded-sec-binary-regions

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Read-only bookkeeping for binary images (firmware images, flash dumps,
container payloads) during **authorized** offline analysis: overflow-checked
`u64` regions, validation of a caller-supplied region list against an image
length (out-of-bounds, overlaps, gaps, alignment, order), a fixed-capacity
sorted region map with binary-search lookup, a `u64`→`usize`-safe slicing
helper (32-bit Xtensa/Arm targets cannot address offsets above 4 GiB), and a
streaming scanner for runs of a fill byte (erased flash `0xFF`, padding `0x00`).
It never parses a specific container format and never modifies data.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no additional API in 0.1.0 |
| `std` | no | Reserved; implies `alloc`; no additional API in 0.1.0 |

## Example

```rust,ignore
use embedded_sec_binary_regions::*;

let regions = [
    Region::new(0x000, 0x020, RegionKind::Header)?,
    Region::new(0x020, 0x7E0, RegionKind::Code)?.with_alignment(0x20)?,
    Region::new(0x900, 0x800, RegionKind::Data)?,
];
let mut findings = [Finding::Empty { index: 0 }; 8];
let s = validate_regions(&regions, 0x1000, &ValidationPolicy::strict(), &mut findings)?;
// findings[..s.written] == [OutOfBounds { index: 2, .. }, Gap { offset: 0x800, len: 0x100 }]

let mut runs = [Region::ZERO; 16];
let mut sink = RegionSink::new(&mut runs);
let mut scanner = FillRunScanner::new(0xFF, 4096)?.with_base_offset(0x1_0000);
for chunk in flash_chunks { scanner.feed(chunk, &mut sink)?; }
scanner.finish(&mut sink);

let mut map = RegionMap::<16>::new();
map.insert(regions[0])?;
let hit = map.find(0x10); // binary search
let bytes = regions[0].slice(&image); // Option<&[u8]>, never panics
```

See `examples/validate_image.rs`.

## Resource use (estimates, not measurements)

| Item | Estimate |
|---|---|
| `Region` | ~48 bytes |
| `RegionMap<N>` | `48 * N + 8` bytes |
| `FillRunScanner` | ~40 bytes, O(1) work per byte |
| `validate_regions` | O(n²) comparisons, n ≤ `max_regions` (default 256); stack < 200 bytes |

No heap, no recursion, no `unsafe`.

## Limitations and unsupported cases

- Regions are caller-supplied; no container format is parsed here.
- Overlap/gap detection is quadratic by design (no allocation); raise
  `max_regions` deliberately.
- `RegionMap` stores only non-empty, non-overlapping regions.
- `slice` returns `None` for regions beyond `usize::MAX` (e.g. above 4 GiB on
  32-bit targets) — stream such images instead.
- The fill-run scanner looks for one fill byte value per instance.

## Reused crates vs. new code

All code is new and dependency-free. `rangemap` (alloc-backed, no validation
report) and `range-overlap` (pairwise only) were evaluated; see
`docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
