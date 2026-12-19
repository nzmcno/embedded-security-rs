//! Approximate frame bit lengths and durations for bus-load estimation.
//!
//! # Classic CAN
//!
//! Following Davis, Burns, Bril and Lukkien, "Controller Area Network (CAN) schedulability
//! analysis: Refuted, revisited and revised" (Real-Time Systems 35, 2007, §3):
//!
//! - unstuffed bits = `g + 8n + 13`, where `g` = 34 (11-bit ID) or 54 (29-bit ID) counts the
//!   stuffable bits before the payload (SOF through the 15-bit CRC, excluding data), `n` =
//!   payload bytes (0 for remote frames). The 13 bits are CRC delimiter, ACK slot, ACK
//!   delimiter, 7-bit end of frame and 3-bit intermission.
//! - worst-case stuff bits = `floor((g + 8n − 1) / 4)`.
//!
//! Hand-checked values: 11-bit/8 bytes = 111 bits unstuffed, 135 worst case; 29-bit/8 bytes =
//! 131 / 160; 11-bit/0 bytes = 47 / 55.
//!
//! # CAN FD (approximation, field sizes from ISO 11898-1:2015, paraphrased)
//!
//! - nominal-rate bits: arbitration (17 for 11-bit: SOF, ID, RRS, IDE, FDF, res, BRS; 36 for
//!   29-bit: SOF, base ID, SRR, IDE, ID extension, RRS, FDF, res, BRS) plus 13 trailing bits.
//! - data-phase bits: ESI 1 + DLC 4 + 8n + stuff count 4 + CRC (17 if n ≤ 16, else 21) +
//!   fixed stuff bits (6 with CRC-17, 7 with CRC-21).
//! - worst-case dynamic stuff bits `floor((arbitration + 5 + 8n − 1) / 4)`, charged at the
//!   **nominal** rate, so the estimate is conservative (too long) when BRS is set.
//! - Without BRS every bit is sent at the nominal rate.
//!
//! Transceiver loop delay, secondary sample point and controller-specific gaps are ignored.

use crate::error::Error;
use crate::frame::{FrameKind, FrameMeta};

/// Bitrates used for duration estimates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BusTiming {
    nominal_bps: u32,
    data_bps: u32,
}

impl BusTiming {
    /// Nominal (arbitration) bitrate and CAN FD data-phase bitrate, in bit/s.
    ///
    /// # Errors
    /// [`Error::ZeroBitrate`] if either is 0.
    pub const fn new(nominal_bps: u32, data_bps: u32) -> Result<Self, Error> {
        if nominal_bps == 0 || data_bps == 0 {
            Err(Error::ZeroBitrate)
        } else {
            Ok(Self {
                nominal_bps,
                data_bps,
            })
        }
    }

    /// Classic CAN: the data-phase bitrate equals the nominal one.
    ///
    /// # Errors
    /// [`Error::ZeroBitrate`] if `bps` is 0.
    pub const fn classic(bps: u32) -> Result<Self, Error> {
        Self::new(bps, bps)
    }

    /// Nominal bitrate (bit/s).
    #[must_use]
    pub const fn nominal_bps(&self) -> u32 {
        self.nominal_bps
    }

    /// Data-phase bitrate (bit/s).
    #[must_use]
    pub const fn data_bps(&self) -> u32 {
        self.data_bps
    }
}

/// Bit stuffing assumption for estimates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StuffingAssumption {
    /// Count no dynamic stuff bits (lower bound for the frame layout).
    None,
    /// Count the worst-case number of dynamic stuff bits (upper bound).
    #[default]
    WorstCase,
}

/// Estimated bits of one frame, split by the rate they are sent at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FrameBits {
    /// Bits sent at the nominal bitrate.
    pub nominal: u32,
    /// Bits sent at the data-phase bitrate (0 unless CAN FD with BRS).
    pub data: u32,
}

impl FrameBits {
    /// Total bits regardless of rate.
    #[must_use]
    pub const fn total(&self) -> u32 {
        self.nominal + self.data
    }
}

/// Estimate the bit length of `frame` (see the module docs for formulas).
#[must_use]
pub fn frame_bits(frame: &FrameMeta, stuffing: StuffingAssumption) -> FrameBits {
    let extended = frame.id().is_extended();
    // At most 64 bytes, so 8n <= 512 and all sums stay far below u32::MAX.
    let payload_bits = 8 * u32::from(frame.data_len());
    match frame.kind() {
        FrameKind::Data | FrameKind::Remote => {
            let g: u32 = if extended { 54 } else { 34 };
            let stuffable = g + payload_bits;
            let stuff = match stuffing {
                StuffingAssumption::None => 0,
                StuffingAssumption::WorstCase => (stuffable - 1) / 4,
            };
            FrameBits {
                nominal: stuffable + 13 + stuff,
                data: 0,
            }
        }
        FrameKind::Fd(flags) => {
            let arbitration: u32 = if extended { 36 } else { 17 };
            let trailing: u32 = 13;
            let (crc, fixed_stuff) = if frame.data_len() <= 16 { (17, 6) } else { (21, 7) };
            let data_phase = 1 + 4 + payload_bits + 4 + crc + fixed_stuff;
            let stuff = match stuffing {
                StuffingAssumption::None => 0,
                StuffingAssumption::WorstCase => (arbitration + 5 + payload_bits - 1) / 4,
            };
            if flags.brs {
                FrameBits {
                    nominal: arbitration + trailing + stuff,
                    data: data_phase,
                }
            } else {
                FrameBits {
                    nominal: arbitration + trailing + stuff + data_phase,
                    data: 0,
                }
            }
        }
    }
}

/// Estimated on-wire duration of `frame` in nanoseconds (each phase rounded down).
#[must_use]
pub fn frame_duration_ns(frame: &FrameMeta, timing: BusTiming, stuffing: StuffingAssumption) -> u64 {
    let bits = frame_bits(frame, stuffing);
    // nominal/data <= ~700 bits, so bits * 1e9 < 1e12 fits in u64.
    let nominal_ns = u64::from(bits.nominal) * 1_000_000_000 / u64::from(timing.nominal_bps);
    let data_ns = u64::from(bits.data) * 1_000_000_000 / u64::from(timing.data_bps);
    nominal_ns + data_ns
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::FdFlags;
    use crate::id::CanId;

    fn std_id() -> CanId {
        CanId::standard(0x123).unwrap()
    }

    fn ext_id() -> CanId {
        CanId::extended(0x18DA_F110).unwrap()
    }

    #[test]
    fn classic_standard_bits() {
        let f8 = FrameMeta::classic(std_id(), 8, &[0; 8], 0).unwrap();
        // 34 + 64 + 13 = 111 unstuffed; stuff = floor(97 / 4) = 24 -> 135.
        assert_eq!(frame_bits(&f8, StuffingAssumption::None).total(), 111);
        assert_eq!(frame_bits(&f8, StuffingAssumption::WorstCase).total(), 135);
        let f0 = FrameMeta::classic(std_id(), 0, &[], 0).unwrap();
        // 34 + 13 = 47; stuff = floor(33 / 4) = 8 -> 55.
        assert_eq!(frame_bits(&f0, StuffingAssumption::None).total(), 47);
        assert_eq!(frame_bits(&f0, StuffingAssumption::WorstCase).total(), 55);
    }

    #[test]
    fn classic_extended_bits() {
        let f8 = FrameMeta::classic(ext_id(), 8, &[0; 8], 0).unwrap();
        // 54 + 64 + 13 = 131; stuff = floor(117 / 4) = 29 -> 160.
        assert_eq!(frame_bits(&f8, StuffingAssumption::None).total(), 131);
        assert_eq!(frame_bits(&f8, StuffingAssumption::WorstCase).total(), 160);
    }

    #[test]
    fn remote_frame_counts_no_payload() {
        let r = FrameMeta::classic_remote(std_id(), 8, 0).unwrap();
        assert_eq!(frame_bits(&r, StuffingAssumption::None).total(), 47);
    }

    #[test]
    fn fd_bits() {
        let brs = FdFlags { brs: true, esi: false };
        let f = FrameMeta::fd(std_id(), 15, &[0; 64], brs, 0).unwrap();
        // data phase: 1 + 4 + 512 + 4 + 21 + 7 = 549; nominal: 17 + 13 = 30.
        assert_eq!(
            frame_bits(&f, StuffingAssumption::None),
            FrameBits { nominal: 30, data: 549 }
        );
        // stuff = floor((17 + 5 + 512 - 1) / 4) = floor(533 / 4) = 133 -> nominal 163.
        assert_eq!(
            frame_bits(&f, StuffingAssumption::WorstCase),
            FrameBits { nominal: 163, data: 549 }
        );
        // Without BRS, 0 bytes: 30 + (1 + 4 + 0 + 4 + 17 + 6) = 62 at the nominal rate.
        let f0 = FrameMeta::fd(std_id(), 0, &[], FdFlags::default(), 0).unwrap();
        assert_eq!(
            frame_bits(&f0, StuffingAssumption::None),
            FrameBits { nominal: 62, data: 0 }
        );
    }

    #[test]
    fn durations() {
        let t = BusTiming::classic(500_000).unwrap();
        let f8 = FrameMeta::classic(std_id(), 8, &[0; 8], 0).unwrap();
        // 135 bits at 500 kbit/s = 135 * 2000 ns = 270 000 ns.
        assert_eq!(frame_duration_ns(&f8, t, StuffingAssumption::WorstCase), 270_000);
        // FD 64 bytes, BRS, no stuffing, 500 kbit/s / 2 Mbit/s:
        // 30 * 2000 + 549 * 500 = 60 000 + 274 500 = 334 500 ns.
        let t = BusTiming::new(500_000, 2_000_000).unwrap();
        let brs = FdFlags { brs: true, esi: false };
        let f = FrameMeta::fd(std_id(), 15, &[0; 64], brs, 0).unwrap();
        assert_eq!(frame_duration_ns(&f, t, StuffingAssumption::None), 334_500);
    }

    #[test]
    fn zero_bitrate_rejected() {
        assert_eq!(BusTiming::classic(0), Err(Error::ZeroBitrate));
        assert_eq!(BusTiming::new(500_000, 0), Err(Error::ZeroBitrate));
    }
}
