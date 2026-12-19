//! Integration tests through the public API only.

use embedded_sec_binary_regions::{
    scan_fill_runs, slice_range, validate_regions, Error, FillRunScanner, Finding, Label, Region,
    RegionKind, RegionMap, RegionSink, ValidationPolicy,
};
use proptest::prelude::*;

/// Synthetic 64-byte "image": 8-byte header, 24 bytes code, 16 bytes erased
/// flash (0xFF), 16 bytes data.
fn synthetic_image() -> [u8; 64] {
    let mut img = [0u8; 64];
    img[..8].copy_from_slice(b"SYNTHIMG");
    for (i, b) in img[8..32].iter_mut().enumerate() {
        *b = 0x40 + (i as u8 % 16);
    }
    img[32..48].fill(0xFF);
    for (i, b) in img[48..].iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    img
}

#[test]
fn end_to_end_layout_check() {
    let img = synthetic_image();
    let header = Region::new(0, 8, RegionKind::Header)
        .unwrap()
        .with_label(Label::new("hdr").unwrap());
    let code = Region::new(8, 24, RegionKind::Code)
        .unwrap()
        .with_alignment(8)
        .unwrap();
    let data = Region::new(48, 16, RegionKind::Data).unwrap();
    let regions = [header, code, data];

    let mut findings = [Finding::Empty { index: 0 }; 8];
    let summary =
        validate_regions(&regions, img.len() as u64, &ValidationPolicy::strict(), &mut findings)
            .unwrap();
    assert_eq!(summary.written, 1);
    assert_eq!(findings[0], Finding::Gap { offset: 32, len: 16 });

    // The gap is exactly the erased run.
    let mut runs = [Region::ZERO; 4];
    let s = scan_fill_runs(&img, 0xFF, 8, &mut runs).unwrap();
    assert_eq!(s.written, 1);
    assert_eq!((runs[0].offset(), runs[0].len()), (32, 16));

    assert_eq!(header.slice(&img), Some(&b"SYNTHIMG"[..]));
    assert_eq!(header.label().as_str(), "hdr");

    let mut map = RegionMap::<4>::new();
    for r in regions {
        map.insert(r).unwrap();
    }
    map.insert(runs[0]).unwrap();
    assert_eq!(map.find(40).map(Region::kind), Some(RegionKind::Fill));
    assert_eq!(map.find(63).map(Region::kind), Some(RegionKind::Data));
    assert_eq!(map.find(64), None);
    assert_eq!(map.insert(Region::new(70, 1, RegionKind::Data).unwrap()), Err(Error::CapacityExceeded));
}

#[test]
fn slicing_large_offsets_returns_none() {
    let img = [0u8; 4];
    // Offsets above u32::MAX are not addressable on 32-bit targets and are
    // out of bounds for this image everywhere.
    assert_eq!(slice_range(&img, 1 << 32, 1), None);
    assert_eq!(slice_range(&img, u64::MAX, 1), None);
    let r = Region::new(u64::MAX - 1, 1, RegionKind::Data).unwrap();
    assert_eq!(r.slice(&img), None);
}

#[test]
fn chunked_flash_dump_with_base_address() {
    let img = synthetic_image();
    let mut out = [Region::ZERO; 4];
    let mut sink = RegionSink::new(&mut out);
    let mut scanner = FillRunScanner::new(0xFF, 4)
        .unwrap()
        .with_base_offset(0x1_0000);
    for chunk in img.chunks(5) {
        scanner.feed(chunk, &mut sink).unwrap();
    }
    scanner.finish(&mut sink);
    let found = sink.as_slice();
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].offset(), found[0].len()), (0x1_0000 + 32, 16));
}

/// Reference implementation: maximal runs found by simple indexing.
fn naive_runs(data: &[u8], fill: u8, min_len: usize) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if data[i] == fill {
            let start = i;
            while i < data.len() && data[i] == fill {
                i += 1;
            }
            if i - start >= min_len {
                out.push((start as u64, (i - start) as u64));
            }
        } else {
            i += 1;
        }
    }
    out
}

fn small_region() -> impl Strategy<Value = (u64, u64)> {
    (0u64..64, 0u64..64)
}

proptest! {
    #[test]
    fn fill_runs_independent_of_chunking(
        data in prop::collection::vec(prop_oneof![Just(0xFFu8), Just(0x00u8), Just(0x5Au8)], 0..256),
        cuts in prop::collection::vec(0usize..256, 0..8),
        min_len in 1usize..6,
    ) {
        let expected = naive_runs(&data, 0xFF, min_len);

        let mut one = [Region::ZERO; 256];
        let s = scan_fill_runs(&data, 0xFF, min_len as u64, &mut one).unwrap();
        let got: Vec<(u64, u64)> = one[..s.written].iter().map(|r| (r.offset(), r.len())).collect();
        prop_assert_eq!(&got, &expected);

        let mut cut_points: Vec<usize> = cuts.into_iter().map(|c| c.min(data.len())).collect();
        cut_points.sort_unstable();
        let mut buf = [Region::ZERO; 256];
        let mut sink = RegionSink::new(&mut buf);
        let mut scanner = FillRunScanner::new(0xFF, min_len as u64).unwrap();
        let mut prev = 0;
        for c in cut_points {
            scanner.feed(&data[prev..c], &mut sink).unwrap();
            prev = c;
        }
        scanner.feed(&data[prev..], &mut sink).unwrap();
        scanner.finish(&mut sink);
        let chunked: Vec<(u64, u64)> = sink.as_slice().iter().map(|r| (r.offset(), r.len())).collect();
        prop_assert_eq!(chunked, expected);
    }

    #[test]
    fn gaps_match_coverage_bitmap(
        spans in prop::collection::vec(small_region(), 0..12),
        image_len in 0u64..128,
    ) {
        let regions: Vec<Region> = spans
            .iter()
            .map(|&(o, l)| Region::new(o, l, RegionKind::Data).unwrap())
            .collect();
        let mut covered = [false; 128];
        for r in &regions {
            for b in r.offset()..r.end() {
                covered[b as usize] = true;
            }
        }
        let mut expected = Vec::new();
        let mut i = 0u64;
        while i < image_len {
            if covered[i as usize] {
                i += 1;
                continue;
            }
            let start = i;
            while i < image_len && !covered[i as usize] {
                i += 1;
            }
            expected.push(Finding::Gap { offset: start, len: i - start });
        }

        let mut policy = ValidationPolicy::bounds_only();
        policy.report_gaps = true;
        let mut out = [Finding::Empty { index: 0 }; 256];
        let s = validate_regions(&regions, image_len, &policy, &mut out).unwrap();
        prop_assert!(!s.truncated());
        let gaps: Vec<Finding> = out[..s.written]
            .iter()
            .copied()
            .filter(|f| matches!(f, Finding::Gap { .. }))
            .collect();
        prop_assert_eq!(gaps, expected);
    }

    #[test]
    fn arbitrary_u64_inputs_never_panic(
        raw in prop::collection::vec((any::<u64>(), any::<u64>(), 1u32..u32::MAX), 0..16),
        image_len in any::<u64>(),
        probe in any::<u64>(),
    ) {
        let mut regions = Vec::new();
        for (o, l, a) in raw {
            match Region::new(o, l, RegionKind::Unknown) {
                Ok(r) => {
                    prop_assert!(o.checked_add(l).is_some());
                    regions.push(r.with_alignment(a).unwrap());
                }
                Err(e) => {
                    prop_assert_eq!(e, Error::OffsetOverflow);
                    prop_assert!(o.checked_add(l).is_none());
                }
            }
        }
        let mut out = [Finding::Empty { index: 0 }; 8];
        let s = validate_regions(&regions, image_len, &ValidationPolicy::strict(), &mut out).unwrap();
        prop_assert!(s.written <= out.len());
        let img = [0u8; 16];
        let mut map = RegionMap::<8>::new();
        for r in &regions {
            let _ = r.slice(&img);
            let _ = map.insert(*r);
        }
        // Map invariant: sorted, non-overlapping.
        for w in map.as_slice().windows(2) {
            prop_assert!(w[0].end() <= w[1].offset());
        }
        if let Some(found) = map.find(probe) {
            prop_assert!(found.contains_offset(probe));
        }
    }
}
