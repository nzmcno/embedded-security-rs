//! Answer To Select (ATS) parsing, ISO/IEC 14443-4, paraphrased.
//!
//! Layout: `TL T0 [TA1] [TB1] [TC1] historical-bytes…`, where TL counts every
//! byte including itself (the CRC_A is not included and must not be passed).
//! When T0 is absent, or an interface byte is not announced, the standard's
//! default values apply: FSCI = 2, TA1 = 0x00, TB1 = 0x40 (FWI 4, SFGI 0),
//! TC1 = 0x02 (CID supported, NAD not supported).

use core::fmt;

use crate::error::Error;

/// Default FSCI when T0 is absent (FSC = 32 bytes).
pub const DEFAULT_FSCI: u8 = 2;
/// Default TA1 (106 kbit/s only, both directions).
pub const DEFAULT_TA1: u8 = 0x00;
/// Default TB1 (FWI = 4, SFGI = 0).
pub const DEFAULT_TB1: u8 = 0x40;
/// Default TC1 (CID supported, NAD not supported).
pub const DEFAULT_TC1: u8 = 0x02;

/// Highest FSCI defined by the original edition (FSC = 256).
pub const FSCI_BASE_MAX: u8 = 8;

/// FSC in bytes for FSCI 0..=12. FSCI 9..=12 (512..4096) were added by a later
/// edition of ISO/IEC 14443-4; 13..=15 are reserved.
const FSC_TABLE: [u16; 13] = [16, 24, 32, 40, 48, 64, 96, 128, 256, 512, 1024, 2048, 4096];

/// Maps an FSCI value to the frame size in bytes; `None` for reserved values.
#[must_use]
pub fn fsci_to_fsc(fsci: u8) -> Option<u16> {
    FSC_TABLE.get(usize::from(fsci)).copied()
}

/// Carrier frequency fc in Hz.
const FC_HZ: u64 = 13_560_000;

/// `(256 * 16 / fc) * 2^exp` in microseconds, rounded down.
/// For `exp <= 14` the result is at most 4_949_031 µs, so it fits `u32`.
fn frame_time_us(exp: u8) -> u32 {
    let cycles = 4096_u64 << u32::from(exp.min(14));
    let us = cycles.saturating_mul(1_000_000) / FC_HZ;
    u32::try_from(us).unwrap_or(u32::MAX)
}

/// TA1: supported bit-rate divisors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ta1(u8);

impl Ta1 {
    /// Wraps a raw TA1 byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// The raw byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// b8: the same divisor is required for both directions.
    #[must_use]
    pub const fn same_divisor_required(self) -> bool {
        self.0 & 0x80 != 0
    }

    /// b7/b6/b5: PICC→PCD divisors 8/4/2 supported, as `(ds8, ds4, ds2)`.
    #[must_use]
    pub const fn picc_to_pcd(self) -> (bool, bool, bool) {
        (self.0 & 0x40 != 0, self.0 & 0x20 != 0, self.0 & 0x10 != 0)
    }

    /// b3/b2/b1: PCD→PICC divisors 8/4/2 supported, as `(dr8, dr4, dr2)`.
    #[must_use]
    pub const fn pcd_to_picc(self) -> (bool, bool, bool) {
        (self.0 & 0x04 != 0, self.0 & 0x02 != 0, self.0 & 0x01 != 0)
    }

    /// b4 is RFU and must be zero.
    #[must_use]
    pub const fn rfu_bit_set(self) -> bool {
        self.0 & 0x08 != 0
    }

    /// Highest PICC→PCD bit rate in kbit/s (106 × divisor, rounded as
    /// customary: 106, 212, 424, 848).
    #[must_use]
    pub const fn max_picc_to_pcd_kbps(self) -> u16 {
        Self::max_rate(self.picc_to_pcd())
    }

    /// Highest PCD→PICC bit rate in kbit/s.
    #[must_use]
    pub const fn max_pcd_to_picc_kbps(self) -> u16 {
        Self::max_rate(self.pcd_to_picc())
    }

    const fn max_rate(bits: (bool, bool, bool)) -> u16 {
        match bits {
            (true, _, _) => 848,
            (false, true, _) => 424,
            (false, false, true) => 212,
            (false, false, false) => 106,
        }
    }
}

/// TB1: frame waiting and start-up frame guard integers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tb1(u8);

impl Tb1 {
    /// Wraps a raw TB1 byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// The raw byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// Frame Waiting time Integer (high nibble); 15 is RFU.
    #[must_use]
    pub const fn fwi(self) -> u8 {
        self.0 >> 4
    }

    /// Start-up Frame Guard time Integer (low nibble); 15 is RFU.
    #[must_use]
    pub const fn sfgi(self) -> u8 {
        self.0 & 0x0F
    }

    /// FWT = (256 × 16 / fc) × 2^FWI in µs (rounded down); `None` for FWI 15.
    #[must_use]
    pub fn fwt_us(self) -> Option<u32> {
        match self.fwi() {
            15 => None,
            fwi => Some(frame_time_us(fwi)),
        }
    }

    /// SFGT in µs (rounded down): 0 for SFGI 0 (no guard time required),
    /// (256 × 16 / fc) × 2^SFGI for 1..=14, `None` for SFGI 15.
    #[must_use]
    pub fn sfgt_us(self) -> Option<u32> {
        match self.sfgi() {
            0 => Some(0),
            15 => None,
            sfgi => Some(frame_time_us(sfgi)),
        }
    }
}

/// TC1: protocol options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tc1(u8);

impl Tc1 {
    /// Wraps a raw TC1 byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// The raw byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self.0
    }

    /// b1: NAD supported.
    #[must_use]
    pub const fn nad_supported(self) -> bool {
        self.0 & 0x01 != 0
    }

    /// b2: CID supported.
    #[must_use]
    pub const fn cid_supported(self) -> bool {
        self.0 & 0x02 != 0
    }

    /// b8..b3 are RFU; returns the set RFU bits.
    #[must_use]
    pub const fn rfu_bits(self) -> u8 {
        self.0 & 0xFC
    }
}

/// Parsed ATS view. `Debug` prints the historical-byte count, not the bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ats<'a> {
    tl: u8,
    t0: Option<u8>,
    ta1: Option<u8>,
    tb1: Option<u8>,
    tc1: Option<u8>,
    historical: &'a [u8],
    trailing_len: usize,
}

impl<'a> Ats<'a> {
    /// TL (length byte).
    #[must_use]
    pub const fn tl(&self) -> u8 {
        self.tl
    }

    /// T0 (format byte), if present.
    #[must_use]
    pub const fn t0(&self) -> Option<u8> {
        self.t0
    }

    /// `true` when T0 b8 (RFU, must be zero) is set.
    #[must_use]
    pub const fn t0_rfu_bit_set(&self) -> bool {
        match self.t0 {
            Some(t0) => t0 & 0x80 != 0,
            None => false,
        }
    }

    /// FSCI (T0 low nibble, or [`DEFAULT_FSCI`] without T0).
    #[must_use]
    pub const fn fsci(&self) -> u8 {
        match self.t0 {
            Some(t0) => t0 & 0x0F,
            None => DEFAULT_FSCI,
        }
    }

    /// FSC in bytes; `None` when FSCI is reserved.
    #[must_use]
    pub fn fsc(&self) -> Option<u16> {
        fsci_to_fsc(self.fsci())
    }

    /// `true` when TA1 was transmitted.
    #[must_use]
    pub const fn ta1_present(&self) -> bool {
        self.ta1.is_some()
    }

    /// `true` when TB1 was transmitted.
    #[must_use]
    pub const fn tb1_present(&self) -> bool {
        self.tb1.is_some()
    }

    /// `true` when TC1 was transmitted.
    #[must_use]
    pub const fn tc1_present(&self) -> bool {
        self.tc1.is_some()
    }

    /// TA1, or the default when absent.
    #[must_use]
    pub const fn ta1(&self) -> Ta1 {
        match self.ta1 {
            Some(b) => Ta1(b),
            None => Ta1(DEFAULT_TA1),
        }
    }

    /// TB1, or the default when absent.
    #[must_use]
    pub const fn tb1(&self) -> Tb1 {
        match self.tb1 {
            Some(b) => Tb1(b),
            None => Tb1(DEFAULT_TB1),
        }
    }

    /// TC1, or the default when absent.
    #[must_use]
    pub const fn tc1(&self) -> Tc1 {
        match self.tc1 {
            Some(b) => Tc1(b),
            None => Tc1(DEFAULT_TC1),
        }
    }

    /// Historical bytes (may be empty).
    #[must_use]
    pub const fn historical_bytes(&self) -> &'a [u8] {
        self.historical
    }

    /// Bytes supplied after the TL-delimited ATS (e.g. a CRC_A passed by
    /// mistake).
    #[must_use]
    pub const fn trailing_len(&self) -> usize {
        self.trailing_len
    }
}

impl fmt::Debug for Ats<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ats")
            .field("tl", &self.tl)
            .field("t0", &self.t0)
            .field("ta1", &self.ta1)
            .field("tb1", &self.tb1)
            .field("tc1", &self.tc1)
            .field("historical_len", &self.historical.len())
            .field("trailing_len", &self.trailing_len)
            .finish()
    }
}

fn take_interface_byte<'a>(rest: &mut &'a [u8], present: bool) -> Result<Option<u8>, Error> {
    if !present {
        return Ok(None);
    }
    let current: &'a [u8] = *rest;
    let (&byte, tail) = current.split_first().ok_or(Error::AtsInterfaceByteMissing)?;
    *rest = tail;
    Ok(Some(byte))
}

/// Parses an ATS (without CRC_A).
///
/// # Errors
///
/// [`Error::AtsEmpty`], [`Error::AtsLengthZero`], [`Error::AtsTruncated`] or
/// [`Error::AtsInterfaceByteMissing`].
pub fn parse_ats(bytes: &[u8]) -> Result<Ats<'_>, Error> {
    let (&tl, _) = bytes.split_first().ok_or(Error::AtsEmpty)?;
    if tl == 0 {
        return Err(Error::AtsLengthZero);
    }
    let ats = bytes.get(..usize::from(tl)).ok_or(Error::AtsTruncated {
        declared: tl,
        available: bytes.len(),
    })?;
    let trailing_len = bytes.len().saturating_sub(ats.len());
    let body = ats.get(1..).unwrap_or(&[]);
    let Some((&t0, mut rest)) = body.split_first() else {
        return Ok(Ats {
            tl,
            t0: None,
            ta1: None,
            tb1: None,
            tc1: None,
            historical: &[],
            trailing_len,
        });
    };
    let ta1 = take_interface_byte(&mut rest, t0 & 0x10 != 0)?;
    let tb1 = take_interface_byte(&mut rest, t0 & 0x20 != 0)?;
    let tc1 = take_interface_byte(&mut rest, t0 & 0x40 != 0)?;
    Ok(Ats {
        tl,
        t0: Some(t0),
        ta1,
        tb1,
        tc1,
        historical: rest,
        trailing_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsc_table() {
        assert_eq!(fsci_to_fsc(0), Some(16));
        assert_eq!(fsci_to_fsc(2), Some(32));
        assert_eq!(fsci_to_fsc(8), Some(256));
        assert_eq!(fsci_to_fsc(9), Some(512));
        assert_eq!(fsci_to_fsc(12), Some(4096));
        assert_eq!(fsci_to_fsc(13), None);
        assert_eq!(fsci_to_fsc(15), None);
    }

    #[test]
    fn full_ats() {
        // TL=5, T0=0x78 (TC1|TB1|TA1 present, FSCI 8), TA1=0x80, TB1=0x70, TC1=0x02.
        let ats = parse_ats(&[0x05, 0x78, 0x80, 0x70, 0x02]).unwrap();
        assert_eq!(ats.fsci(), 8);
        assert_eq!(ats.fsc(), Some(256));
        assert!(ats.ta1_present() && ats.tb1_present() && ats.tc1_present());
        assert!(ats.ta1().same_divisor_required());
        assert_eq!(ats.ta1().max_picc_to_pcd_kbps(), 106);
        assert_eq!(ats.tb1().fwi(), 7);
        assert_eq!(ats.tb1().sfgi(), 0);
        assert!(ats.tc1().cid_supported());
        assert!(!ats.tc1().nad_supported());
        assert!(ats.historical_bytes().is_empty());
        assert_eq!(ats.trailing_len(), 0);
    }

    #[test]
    fn tl_only_uses_defaults() {
        let ats = parse_ats(&[0x01]).unwrap();
        assert_eq!(ats.t0(), None);
        assert_eq!(ats.fsci(), DEFAULT_FSCI);
        assert_eq!(ats.fsc(), Some(32));
        assert_eq!(ats.ta1().to_byte(), DEFAULT_TA1);
        assert_eq!(ats.tb1().fwi(), 4);
        assert_eq!(ats.tc1().to_byte(), DEFAULT_TC1);
        assert!(!ats.t0_rfu_bit_set());
    }

    #[test]
    fn historical_bytes_and_trailing() {
        // TL=4, T0=0x02 (no interface bytes, FSCI 2), historical AA BB; then 2 trailing (CRC passed by mistake).
        let ats = parse_ats(&[0x04, 0x02, 0xAA, 0xBB, 0x12, 0x34]).unwrap();
        assert_eq!(ats.historical_bytes(), &[0xAA, 0xBB]);
        assert_eq!(ats.trailing_len(), 2);
        assert!(!ats.ta1_present());
    }

    #[test]
    fn malformed_ats() {
        assert_eq!(parse_ats(&[]), Err(Error::AtsEmpty));
        assert_eq!(parse_ats(&[0x00]), Err(Error::AtsLengthZero));
        assert_eq!(
            parse_ats(&[0x05, 0x78]),
            Err(Error::AtsTruncated {
                declared: 5,
                available: 2
            })
        );
        // T0 announces TA1, TB1, TC1 but TL=3 covers only T0 and one byte.
        assert_eq!(parse_ats(&[0x03, 0x70, 0x00]), Err(Error::AtsInterfaceByteMissing));
    }

    #[test]
    fn ta1_bit_rates() {
        assert_eq!(Ta1::from_byte(0x77).max_picc_to_pcd_kbps(), 848);
        assert_eq!(Ta1::from_byte(0x77).max_pcd_to_picc_kbps(), 848);
        assert_eq!(Ta1::from_byte(0x22).max_picc_to_pcd_kbps(), 424);
        assert_eq!(Ta1::from_byte(0x22).max_pcd_to_picc_kbps(), 424);
        assert_eq!(Ta1::from_byte(0x11).max_picc_to_pcd_kbps(), 212);
        assert_eq!(Ta1::from_byte(0x00).max_pcd_to_picc_kbps(), 106);
        assert!(Ta1::from_byte(0x08).rfu_bit_set());
    }

    #[test]
    fn frame_waiting_times() {
        // FWT = 4096 / 13.56 MHz × 2^FWI:
        // FWI 0: 4096e6 / 13.56e6 = 302.06 → 302 µs
        // FWI 4: 65536e6 / 13.56e6 = 4833.04 → 4833 µs
        // FWI 14: 67108864e6 / 13.56e6 = 4_949_031.27 → 4_949_031 µs
        assert_eq!(Tb1::from_byte(0x00).fwt_us(), Some(302));
        assert_eq!(Tb1::from_byte(0x40).fwt_us(), Some(4833));
        assert_eq!(Tb1::from_byte(0xE0).fwt_us(), Some(4_949_031));
        assert_eq!(Tb1::from_byte(0xF0).fwt_us(), None);
        assert_eq!(Tb1::from_byte(0x00).sfgt_us(), Some(0));
        assert_eq!(Tb1::from_byte(0x01).sfgt_us(), Some(604)); // 8192e6/13.56e6 = 604.13
        assert_eq!(Tb1::from_byte(0x0F).sfgt_us(), None);
    }

    #[test]
    fn tc1_rfu() {
        assert_eq!(Tc1::from_byte(0x03).rfu_bits(), 0);
        assert_eq!(Tc1::from_byte(0x83).rfu_bits(), 0x80);
    }
}
