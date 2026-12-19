//! Validates a synthetic image layout and lists erased-flash runs.
//!
//! Host example (uses `std` for printing only); the library itself is
//! `no_std`. Authored, not executed.

use embedded_sec_binary_regions::{
    scan_fill_runs, validate_regions, Finding, Label, Region, RegionKind, ValidationPolicy,
};

fn main() -> Result<(), embedded_sec_binary_regions::Error> {
    // Synthetic 4 KiB image: header, code, then erased flash (0xFF).
    let mut image = [0xFFu8; 4096];
    image[..16].copy_from_slice(b"SYNTHETIC-HEADER");
    for (i, b) in image[16..2048].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }

    let regions = [
        Region::new(0, 16, RegionKind::Header)?.with_label(Label::new("hdr")?),
        Region::new(16, 2032, RegionKind::Code)?.with_alignment(16)?,
        // Deliberately overlapping and out of bounds, to show findings.
        Region::new(2040, 4096, RegionKind::Data)?.with_label(Label::new("data")?),
    ];

    let mut findings = [Finding::Empty { index: 0 }; 16];
    let summary = validate_regions(
        &regions,
        image.len() as u64,
        &ValidationPolicy::strict(),
        &mut findings,
    )?;
    println!(
        "{} finding(s){}",
        summary.total,
        if summary.truncated() { " (truncated)" } else { "" }
    );
    for f in &findings[..summary.written] {
        println!("  {f}");
    }

    let mut runs = [Region::ZERO; 8];
    let s = scan_fill_runs(&image, 0xFF, 256, &mut runs)?;
    for r in &runs[..s.written] {
        println!("erased run at {:#x}, {} bytes", r.offset(), r.len());
    }
    Ok(())
}
