//! Integration tests through the public API only.
//! Authored, not executed (Validation: NOT_RUN).

use embedded_sec_entropy_estimate::{
    chi_square, classify_regions, entropy_profile, fixed, min_entropy_mcv, shannon_entropy,
    total_windows, ByteHistogram, ClassThresholds, EntropyBits, EntropyClass, Error, Region,
    WindowConfig, WindowEntropy,
};
use proptest::prelude::*;

/// Synthetic "firmware-like" image: erased padding (0xFF), a repetitive
/// 16-value table, and a block where every 512-byte window contains each byte
/// value exactly twice (`i * 167 mod 256` is a permutation because 167 is odd),
/// so every expected entropy is exactly derivable.
fn synthetic_image() -> [u8; 4096] {
    let mut img = [0xFFu8; 4096];
    for (i, b) in img[1024..2048].iter_mut().enumerate() {
        *b = (i % 16) as u8;
    }
    for (i, b) in img[2048..].iter_mut().enumerate() {
        *b = ((i * 167) % 256) as u8;
    }
    img
}

#[test]
fn known_answers() {
    assert_eq!(shannon_entropy(&[0u8; 64]), Ok(EntropyBits::ZERO));
    let all: [u8; 256] = core::array::from_fn(|i| i as u8);
    assert_eq!(shannon_entropy(&all), Ok(EntropyBits::MAX_PER_BYTE));
    assert_eq!(shannon_entropy(&[3, 4]), Ok(EntropyBits::from_q16(1 << 16)));
    assert_eq!(chi_square(&all).map(|c| c.statistic_q16()), Ok(0));
    assert_eq!(min_entropy_mcv(&all).map(|m| m.point()), Ok(EntropyBits::MAX_PER_BYTE));
}

#[test]
fn errors() {
    assert_eq!(shannon_entropy(&[]), Err(Error::EmptyInput));
    assert_eq!(WindowConfig::new(0, 0), Err(Error::InvalidWindow));
    assert_eq!(
        ClassThresholds::new(EntropyBits::MAX_PER_BYTE, EntropyBits::ZERO),
        Err(Error::InvalidThresholds)
    );
}

#[test]
fn histogram_streaming_equals_one_shot() {
    let img = synthetic_image();
    let mut h = ByteHistogram::new();
    for chunk in img.chunks(100) {
        h.update(chunk);
    }
    assert_eq!(h.total(), 4096);
    assert_eq!(h.shannon_entropy(), shannon_entropy(&img));
}

#[test]
fn profile_and_regions_on_synthetic_image() {
    let img = synthetic_image();
    let cfg = WindowConfig::new(512, 512).unwrap();
    let mut windows = [WindowEntropy::EMPTY; 8];
    let s = entropy_profile(&img, cfg, &mut windows);
    assert_eq!(s.total_windows, 8);
    assert_eq!(s.written, 8);
    // Padding windows are exactly 0; the 16-value table is exactly 4 bits
    // (512 bytes = 32 copies of 0..16, each value equally often).
    assert_eq!(windows[0].entropy, EntropyBits::ZERO);
    assert_eq!(windows[1].entropy, EntropyBits::ZERO);
    assert_eq!(windows[2].entropy, EntropyBits::from_q16(4 << 16));
    assert_eq!(windows[3].entropy, EntropyBits::from_q16(4 << 16));
    // Permutation block: each value exactly twice per window -> exactly 8.
    for w in &windows[4..8] {
        assert_eq!(w.entropy, EntropyBits::MAX_PER_BYTE);
    }

    let t = ClassThresholds::new(
        EntropyBits::from_milli_bits(1_000),
        EntropyBits::from_milli_bits(4_500),
    )
    .unwrap();
    let mut regions = [Region::EMPTY; 8];
    let r = classify_regions(&windows[..s.written], t, &mut regions);
    assert_eq!(r.written, 3);
    assert_eq!(r.total_regions, 3);
    assert_eq!(regions[0].class, EntropyClass::Low);
    assert_eq!((regions[0].start, regions[0].end), (0, 1024));
    assert_eq!(regions[1].class, EntropyClass::Medium);
    assert_eq!((regions[1].start, regions[1].end), (1024, 2048));
    assert_eq!(regions[2].class, EntropyClass::High);
    assert_eq!((regions[2].start, regions[2].end), (2048, 4096));
    assert_eq!(regions[2].windows, 4);
}

#[test]
fn log2_helper_is_public_and_exact_on_powers_of_two() {
    assert_eq!(fixed::log2_q16(1024), Some(10 << 16));
    assert_eq!(fixed::isqrt_u128(1 << 64), 1 << 32);
}

proptest! {
    #[test]
    fn shannon_never_panics_and_is_bounded(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        match shannon_entropy(&data) {
            Ok(h) => prop_assert!(h <= EntropyBits::MAX_PER_BYTE),
            Err(e) => {
                prop_assert_eq!(e, Error::EmptyInput);
                prop_assert!(data.is_empty());
            }
        }
    }

    #[test]
    fn min_entropy_bound_not_above_point_and_point_not_above_shannon(
        data in proptest::collection::vec(any::<u8>(), 1..2048)
    ) {
        let m = min_entropy_mcv(&data).unwrap();
        let h = shannon_entropy(&data).unwrap();
        prop_assert!(m.bits_per_byte() <= m.point());
        // Min-entropy <= Shannon entropy mathematically; allow fixed-point
        // tolerance of 0.001 bit (66 Q16 units).
        prop_assert!(m.point().to_q16() <= h.to_q16() + 66);
    }

    #[test]
    fn profile_never_writes_past_output(
        data in proptest::collection::vec(any::<u8>(), 0..1500),
        window in 1usize..300,
        step in 1usize..300,
        out_len in 0usize..20,
    ) {
        let cfg = WindowConfig::new(window, step).unwrap();
        let mut out = [WindowEntropy::EMPTY; 20];
        let s = entropy_profile(&data, cfg, &mut out[..out_len]);
        prop_assert!(s.written <= out_len);
        prop_assert_eq!(s.total_windows, total_windows(data.len(), cfg));
        prop_assert!(s.written <= s.total_windows);
        for w in &out[..s.written] {
            prop_assert!(w.end() <= data.len());
            prop_assert!(w.entropy <= EntropyBits::MAX_PER_BYTE);
        }
    }
}
