//! Heuristic channel-overlap model.
//!
//! **This is a planning heuristic, not a spectral computation.**
//!
//! 2.4 GHz channels sit on a 5 MHz grid while transmissions are nominally
//! 20 MHz (OFDM) to 22 MHz (DSSS) wide, so neighbouring channel numbers share
//! spectrum. The model gives two 2.4 GHz channels whose centre frequencies are
//! `Δf` MHz apart an overlap weight of `max(0, 25 − Δf) × 40` per mille:
//!
//! | Distance (channels) | Δf (MHz) | Weight (‰) |
//! |---|---|---|
//! | 0 | 0 | 1000 |
//! | ±1 | 5 | 800 |
//! | ±2 | 10 | 600 |
//! | ±3 | 15 | 400 |
//! | ±4 | 20 | 200 |
//! | ±5 or more | ≥ 25 | 0 |
//!
//! Channel 14 is handled by frequency (12 MHz from channel 13 → 520 ‰).
//! The model ignores transmit spectral masks, 40 MHz operation, transmit
//! power, airtime and non-Wi-Fi interference.
//!
//! 5 GHz and 6 GHz channels are treated as non-overlapping 20 MHz channels:
//! 1000 ‰ for the same channel, 0 otherwise. Channels in different bands never
//! overlap.

use crate::channel::{Band, Channel};

/// Centre-frequency distance (MHz) at and beyond which 2.4 GHz channels are
/// considered non-overlapping by the heuristic.
pub const OVERLAP_SPAN_MHZ: u16 = 25;

/// Weight given to two identical channels, in per mille.
pub const FULL_OVERLAP_PERMILLE: u16 = 1000;

/// Heuristic overlap weight between two channels, in per mille (0–1000).
///
/// See the [module documentation](self) for the model. The function is
/// symmetric: `overlap_weight_permille(a, b) == overlap_weight_permille(b, a)`.
#[must_use]
pub fn overlap_weight_permille(a: Channel, b: Channel) -> u16 {
    if a.band() != b.band() {
        return 0;
    }
    match a.band() {
        Band::Ghz2_4 => {
            let distance = a.center_freq_mhz().abs_diff(b.center_freq_mhz());
            if distance >= OVERLAP_SPAN_MHZ {
                0
            } else {
                // (25 - distance) is in 1..=25; times 40 is at most 1000.
                (OVERLAP_SPAN_MHZ - distance) * (FULL_OVERLAP_PERMILLE / OVERLAP_SPAN_MHZ)
            }
        }
        Band::Ghz5 | Band::Ghz6 => {
            if a.number() == b.number() {
                FULL_OVERLAP_PERMILLE
            } else {
                0
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ch(band: Band, n: u8) -> Channel {
        Channel::new(band, n).unwrap()
    }

    #[test]
    fn ghz2_4_weights_by_distance() {
        let c1 = ch(Band::Ghz2_4, 1);
        let expected = [1000u16, 800, 600, 400, 200, 0, 0];
        for (offset, want) in expected.iter().enumerate() {
            let n = 1 + u8::try_from(offset).unwrap();
            assert_eq!(
                overlap_weight_permille(c1, ch(Band::Ghz2_4, n)),
                *want,
                "1 vs {n}"
            );
        }
    }

    #[test]
    fn channel_14_uses_frequency_distance() {
        // 2484 - 2472 = 12 MHz -> (25 - 12) * 40 = 520.
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz2_4, 13), ch(Band::Ghz2_4, 14)),
            520
        );
        // 2484 - 2467 = 17 MHz -> (25 - 17) * 40 = 320.
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz2_4, 12), ch(Band::Ghz2_4, 14)),
            320
        );
        // 2484 - 2457 = 27 MHz -> 0.
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz2_4, 10), ch(Band::Ghz2_4, 14)),
            0
        );
    }

    #[test]
    fn non_overlapping_trio() {
        let (c1, c6, c11) = (
            ch(Band::Ghz2_4, 1),
            ch(Band::Ghz2_4, 6),
            ch(Band::Ghz2_4, 11),
        );
        assert_eq!(overlap_weight_permille(c1, c6), 0);
        assert_eq!(overlap_weight_permille(c6, c11), 0);
    }

    #[test]
    fn ghz5_and_ghz6_cochannel_only() {
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz5, 36), ch(Band::Ghz5, 36)),
            1000
        );
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz5, 36), ch(Band::Ghz5, 40)),
            0
        );
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz6, 1), ch(Band::Ghz6, 1)),
            1000
        );
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz6, 1), ch(Band::Ghz6, 2)),
            0
        );
    }

    #[test]
    fn different_bands_never_overlap() {
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz2_4, 1), ch(Band::Ghz6, 1)),
            0
        );
        assert_eq!(
            overlap_weight_permille(ch(Band::Ghz5, 36), ch(Band::Ghz6, 37)),
            0
        );
    }

    #[test]
    fn symmetric_over_all_ghz2_4_pairs() {
        for a in Band::Ghz2_4.channels() {
            for b in Band::Ghz2_4.channels() {
                assert_eq!(overlap_weight_permille(a, b), overlap_weight_permille(b, a));
                assert!(overlap_weight_permille(a, b) <= FULL_OVERLAP_PERMILLE);
            }
        }
    }
}
