#![no_main]

use embedded_sec_binary_regions::{
    validate_regions, FillRunScanner, Finding, Region, RegionKind, RegionMap, RegionSink,
    ValidationPolicy,
};
use libfuzzer_sys::fuzz_target;

fn read_u64(bytes: &[u8]) -> u64 {
    let mut buf = [0u8; 8];
    for (dst, src) in buf.iter_mut().zip(bytes) {
        *dst = *src;
    }
    u64::from_le_bytes(buf)
}

fuzz_target!(|data: &[u8]| {
    // Interpret the input as up to 32 (offset, len, align) records of 20 bytes,
    // followed by an image length; also scan the raw input for fill runs.
    let mut regions = [Region::ZERO; 32];
    let mut n = 0;
    for rec in data.chunks_exact(20).take(32) {
        let offset = read_u64(&rec[0..8]);
        let len = read_u64(&rec[8..16]);
        let align = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]);
        if let Ok(r) = Region::new(offset, len, RegionKind::Unknown) {
            let r = r.with_alignment(align).unwrap_or(r);
            assert!(r.offset().checked_add(r.len()).is_some());
            regions[n] = r;
            n += 1;
        }
    }
    let image_len = read_u64(data.get(data.len().saturating_sub(8)..).unwrap_or(&[]));

    let mut out = [Finding::Empty { index: 0 }; 16];
    let summary = validate_regions(&regions[..n], image_len, &ValidationPolicy::strict(), &mut out)
        .expect("32 regions is within the default limit");
    assert!(summary.written <= out.len());
    assert!(summary.total >= summary.written);

    let mut map = RegionMap::<16>::new();
    for r in &regions[..n] {
        let _ = r.slice(data);
        let _ = map.insert(*r);
    }
    for w in map.as_slice().windows(2) {
        assert!(w[0].end() <= w[1].offset());
    }
    if let Some(found) = map.find(image_len) {
        assert!(found.contains_offset(image_len));
    }

    let mut buf = [Region::ZERO; 8];
    let mut sink = RegionSink::new(&mut buf);
    let mut scanner = FillRunScanner::new(0xFF, 2).expect("non-zero min length");
    for chunk in data.chunks(7) {
        scanner.feed(chunk, &mut sink).expect("small input cannot overflow u64");
    }
    scanner.finish(&mut sink);
    for r in sink.as_slice() {
        assert!(r.len() >= 2);
        assert_eq!(r.kind(), RegionKind::Fill);
    }
});
