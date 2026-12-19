//! Band and channel model.
//!
//! Channel numbering follows the IEEE Std 802.11 channel plans (paraphrased;
//! clause and table numbers vary between revisions of the standard):
//!
//! - 2.4 GHz (DSSS PHY channel plan): channels 1–13 are centred at
//!   `2407 + 5·n` MHz; channel 14 is centred at 2484 MHz.
//! - 5 GHz (Annex E global operating classes, 20 MHz): channels 36–64,
//!   100–144 and 149–177 in steps of 4, centred at `5000 + 5·n` MHz.
//! - 6 GHz (Annex E global operating classes, 20 MHz): channels `n` with
//!   `n ≡ 1 (mod 4)` from 1 to 233, centred at `5950 + 5·n` MHz, plus
//!   channel 2 centred at 5935 MHz.
//!
//! Regulatory availability (which channels are permitted in a country) is not
//! modelled. Bonded-channel centre numbers (for example 5 GHz channel 38 or 42)
//! are rejected because they are not 20 MHz primary channels.

use core::fmt;

use crate::Error;

/// 5 GHz 20 MHz channel numbers accepted by this crate, ascending.
const CHANNELS_5GHZ: [u8; 28] = [
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165, 169, 173, 177,
];

/// Radio frequency band of a channel.
///
/// The ESP32-S3 radio is 2.4 GHz only; 5 GHz and 6 GHz are modelled so that
/// observations from other receivers can be summarised with the same types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Band {
    /// 2.4 GHz ISM band (channels 1–14).
    Ghz2_4,
    /// 5 GHz band.
    Ghz5,
    /// 6 GHz band.
    Ghz6,
}

impl Band {
    /// Iterates over every channel number this crate accepts in the band, in
    /// ascending order.
    #[must_use]
    pub const fn channels(self) -> BandChannels {
        BandChannels {
            band: self,
            next: 1,
        }
    }

    /// Returns `true` when `number` is an accepted 20 MHz channel in this band.
    #[must_use]
    pub fn is_valid_channel(self, number: u8) -> bool {
        match self {
            Self::Ghz2_4 => (1..=14).contains(&number),
            Self::Ghz5 => CHANNELS_5GHZ.binary_search(&number).is_ok(),
            Self::Ghz6 => number == 2 || ((1..=233).contains(&number) && number % 4 == 1),
        }
    }
}

impl fmt::Display for Band {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Ghz2_4 => "2.4 GHz",
            Self::Ghz5 => "5 GHz",
            Self::Ghz6 => "6 GHz",
        })
    }
}

/// Iterator over the accepted channels of a [`Band`], ascending.
///
/// Created by [`Band::channels`]. Yields at most 255 items.
#[derive(Debug, Clone)]
pub struct BandChannels {
    band: Band,
    next: u16,
}

impl Iterator for BandChannels {
    type Item = Channel;

    fn next(&mut self) -> Option<Channel> {
        // Bounded: `next` only grows and the loop stops at 256.
        while self.next <= u16::from(u8::MAX) {
            let candidate = u8::try_from(self.next).ok()?;
            self.next = self.next.saturating_add(1);
            if self.band.is_valid_channel(candidate) {
                return Some(Channel {
                    band: self.band,
                    number: candidate,
                });
            }
        }
        None
    }
}

/// A validated 20 MHz Wi-Fi channel: a band and a channel number.
///
/// Ordering is by band (2.4 GHz < 5 GHz < 6 GHz), then by channel number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Channel {
    band: Band,
    number: u8,
}

impl Channel {
    /// Validates `number` in `band`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChannel`] when the number is not an accepted channel of
    /// the band (see the module documentation).
    pub fn new(band: Band, number: u8) -> Result<Self, Error> {
        if band.is_valid_channel(number) {
            Ok(Self { band, number })
        } else {
            Err(Error::InvalidChannel { band, number })
        }
    }

    /// Band of the channel.
    #[must_use]
    pub const fn band(self) -> Band {
        self.band
    }

    /// Channel number within the band.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.number
    }

    /// Nominal centre frequency of the 20 MHz channel in MHz.
    #[must_use]
    pub fn center_freq_mhz(self) -> u16 {
        let n = u16::from(self.number);
        // Maximum value: 5950 + 5 * 233 = 7115, far below u16::MAX.
        match self.band {
            Band::Ghz2_4 if self.number == 14 => 2484,
            Band::Ghz2_4 => 2407 + 5 * n,
            Band::Ghz5 => 5000 + 5 * n,
            Band::Ghz6 if self.number == 2 => 5935,
            Band::Ghz6 => 5950 + 5 * n,
        }
    }
}

impl fmt::Display for Channel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ch {}", self.band, self.number)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn ghz2_4_boundaries() {
        assert!(Channel::new(Band::Ghz2_4, 0).is_err());
        assert!(Channel::new(Band::Ghz2_4, 1).is_ok());
        assert!(Channel::new(Band::Ghz2_4, 13).is_ok());
        assert!(Channel::new(Band::Ghz2_4, 14).is_ok());
        assert_eq!(
            Channel::new(Band::Ghz2_4, 15),
            Err(Error::InvalidChannel {
                band: Band::Ghz2_4,
                number: 15
            })
        );
        assert!(Channel::new(Band::Ghz2_4, 255).is_err());
    }

    #[test]
    fn ghz5_accepts_only_listed_primary_channels() {
        for n in [36u8, 48, 64, 100, 144, 149, 165, 177] {
            assert!(Channel::new(Band::Ghz5, n).is_ok(), "5 GHz {n}");
        }
        for n in [0u8, 1, 32, 34, 38, 42, 68, 96, 146, 181, 255] {
            assert!(Channel::new(Band::Ghz5, n).is_err(), "5 GHz {n}");
        }
    }

    #[test]
    fn ghz6_accepts_raster_and_channel_2() {
        for n in [1u8, 2, 5, 9, 229, 233] {
            assert!(Channel::new(Band::Ghz6, n).is_ok(), "6 GHz {n}");
        }
        for n in [0u8, 3, 4, 6, 234, 237, 255] {
            assert!(Channel::new(Band::Ghz6, n).is_err(), "6 GHz {n}");
        }
    }

    #[test]
    fn center_frequencies_follow_channel_plan() {
        let f = |b, n| Channel::new(b, n).map(Channel::center_freq_mhz);
        assert_eq!(f(Band::Ghz2_4, 1), Ok(2412));
        assert_eq!(f(Band::Ghz2_4, 6), Ok(2437));
        assert_eq!(f(Band::Ghz2_4, 13), Ok(2472));
        assert_eq!(f(Band::Ghz2_4, 14), Ok(2484));
        assert_eq!(f(Band::Ghz5, 36), Ok(5180));
        assert_eq!(f(Band::Ghz5, 177), Ok(5885));
        assert_eq!(f(Band::Ghz6, 1), Ok(5955));
        assert_eq!(f(Band::Ghz6, 2), Ok(5935));
        assert_eq!(f(Band::Ghz6, 233), Ok(7115));
    }

    #[test]
    fn band_channel_counts() {
        assert_eq!(Band::Ghz2_4.channels().count(), 14);
        assert_eq!(Band::Ghz5.channels().count(), 28);
        // 59 channels on the n ≡ 1 (mod 4) raster plus channel 2.
        assert_eq!(Band::Ghz6.channels().count(), 60);
    }

    #[test]
    fn band_channels_are_ascending_and_valid() {
        for band in [Band::Ghz2_4, Band::Ghz5, Band::Ghz6] {
            let mut prev: Option<Channel> = None;
            for ch in band.channels() {
                assert_eq!(ch.band(), band);
                assert_eq!(Channel::new(band, ch.number()), Ok(ch));
                if let Some(p) = prev {
                    assert!(p < ch);
                }
                prev = Some(ch);
            }
        }
    }

    #[test]
    fn ordering_is_band_then_number() {
        let a = Channel::new(Band::Ghz2_4, 14).unwrap();
        let b = Channel::new(Band::Ghz5, 36).unwrap();
        let c = Channel::new(Band::Ghz6, 1).unwrap();
        assert!(a < b && b < c);
    }

    #[test]
    fn display() {
        let ch = Channel::new(Band::Ghz5, 36).unwrap();
        assert_eq!(ch.to_string(), "5 GHz ch 36");
    }
}
