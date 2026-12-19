//! Classifies regions of a synthetic image as low / medium / high entropy.
//! Authored, not executed (Validation: NOT_RUN). Host example (uses std).

use embedded_sec_entropy_estimate::{
    classify_regions, entropy_profile, min_entropy_mcv, shannon_entropy, ClassThresholds,
    EntropyBits, Region, WindowConfig, WindowEntropy,
};

fn main() {
    // Synthetic data only: erased flash, a small table, then LCG noise.
    let mut image = [0xFFu8; 8192];
    for (i, b) in image[2048..4096].iter_mut().enumerate() {
        *b = (i % 32) as u8;
    }
    let mut s: u32 = 1;
    for b in image[4096..].iter_mut() {
        s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *b = (s >> 24) as u8;
    }

    if let Ok(h) = shannon_entropy(&image) {
        println!("whole image: {h} bits/byte (statistical estimate)");
    }
    if let Ok(m) = min_entropy_mcv(&image) {
        println!("MCV min-entropy bound: {} bits/byte", m.bits_per_byte());
    }

    let Ok(cfg) = WindowConfig::new(1024, 512) else { return };
    let mut windows = [WindowEntropy::EMPTY; 32];
    let summary = entropy_profile(&image, cfg, &mut windows);

    let Ok(thresholds) = ClassThresholds::new(
        EntropyBits::from_milli_bits(2_000),
        EntropyBits::from_milli_bits(7_500),
    ) else {
        return;
    };
    let mut regions = [Region::EMPTY; 16];
    let r = classify_regions(&windows[..summary.written], thresholds, &mut regions);
    for region in &regions[..r.written] {
        println!(
            "{:#07x}..{:#07x} {:?} ({}..{} bits)",
            region.start, region.end, region.class, region.min, region.max
        );
    }
}
