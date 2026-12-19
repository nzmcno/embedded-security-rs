//! Philips RC-5 decoder (receive-only).
//!
//! Timing from the public SB-Projects description
//! (<https://www.sbprojects.net/knowledge/ir/rc5.php>, checked 2026-12-19): bi-phase
//! (Manchester) coding with a 1.778 ms bit time, i.e. ~889 µs half bits. A logical 0 has the
//! burst in the first half, a logical 1 in the second half. A message has 14 bits sent MSB
//! first: two start bits S1 and S2 (both 1), a toggle bit, 5 address bits, 6 command bits.
//! Extended RC-5 reuses S2 as the *inverted* 7th command bit.
//!
//! Because S1 is a logical 1, its first (idle) half is invisible: the captured train starts
//! with a mark. If the last bit is 0, its idle second half merges into the trailing gap.

use crate::error::DecodeError;
use crate::fit::{Fitted, Reader};
use crate::pulse::{Level, Pulse};
use crate::tolerance::Tolerance;

/// Half-bit duration (1.778 ms / 2, rounded).
pub const HALF_BIT_US: u32 = 889;
/// Bits per message.
pub const BITS: usize = 14;
const HALF_BITS: usize = 2 * BITS;

/// A decoded RC-5 message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Rc5Frame {
    /// 5-bit address.
    pub address: u8,
    /// 6-bit command, or 7-bit for extended RC-5.
    pub command: u8,
    /// Toggle bit (changes on each new key press).
    pub toggle: bool,
    /// `true` if S2 was 0 (extended RC-5, command bit 6 set).
    pub extended: bool,
}

impl Rc5Frame {
    /// Interprets 14 bits, MSB first (bit 13 = S1, bit 0 = last command bit).
    #[must_use]
    pub fn from_bits(bits: u16) -> Self {
        let s2 = (bits >> 12) & 1;
        let toggle = (bits >> 11) & 1 == 1;
        // Masks keep values below 32 / 64, so the narrowing casts are lossless.
        let address = ((bits >> 6) & 0x1F) as u8;
        let command6 = (bits & 0x3F) as u8;
        let extended = s2 == 0;
        let command = if extended { command6 | 0x40 } else { command6 };
        Self {
            address,
            command,
            toggle,
            extended,
        }
    }
}

/// Decodes one RC-5 message.
///
/// Leading spaces and one trailing space are ignored. Each pulse must be one or two half bits
/// long within `tolerance`.
///
/// # Errors
///
/// [`DecodeError`] describing the first deviation from the protocol.
pub fn decode<I: IntoIterator<Item = Pulse>>(
    pulses: I,
    tolerance: Tolerance,
) -> Result<Fitted<Rc5Frame>, DecodeError> {
    let mut r = Reader::new(pulses.into_iter(), tolerance);
    if r.is_empty() {
        return Err(DecodeError::Empty);
    }
    let mut halves = [Level::Space; HALF_BITS];
    // halves[0] is the invisible idle first half of S1.
    let mut n: usize = 1;
    while let Some((index, p)) = r.take() {
        if p.level == Level::Space && r.peek().is_none() {
            // Trailing gap.
            break;
        }
        let units = r.classify_pulse(index, p, &[HALF_BIT_US, 2 * HALF_BIT_US])? + 1;
        for _ in 0..units {
            let slot = halves.get_mut(n).ok_or(DecodeError::TooLong)?;
            *slot = p.level;
            n += 1;
        }
    }
    if n == HALF_BITS - 1 {
        // Last bit is 0: its idle second half is part of the trailing gap.
        // `halves[HALF_BITS - 1]` is already `Space`.
        n = HALF_BITS;
    }
    if n != HALF_BITS {
        return Err(DecodeError::Truncated);
    }
    let mut bits: u16 = 0;
    for i in 0..BITS {
        let first = halves.get(2 * i).copied();
        let second = halves.get(2 * i + 1).copied();
        let bit = match (first, second) {
            (Some(Level::Space), Some(Level::Mark)) => 1,
            (Some(Level::Mark), Some(Level::Space)) => 0,
            _ => {
                // `2 * i < 28`, fits in u8.
                return Err(DecodeError::ManchesterViolation {
                    half_bit: u8::try_from(2 * i).unwrap_or(u8::MAX),
                });
            }
        };
        bits = (bits << 1) | bit;
    }
    let fit = r.finish()?;
    Ok(Fitted::new(Rc5Frame::from_bits(bits), fit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::PulseTrain;

    const H: u32 = HALF_BIT_US;
    const D: u32 = 2 * HALF_BIT_US;

    /// Address 5, command 0x35, toggle 0 (the SB-Projects example values).
    /// Bits MSB first: S1=1 S2=1 T=0 | 00101 | 110101.
    /// Half bits (1 -> space,mark; 0 -> mark,space), dropping the invisible first space:
    /// M S MM S M S M SS MM SS M S M S MM SS MM SS M -> run lengths below.
    const EXAMPLE: [u32; 19] = [H, H, D, H, H, H, H, D, D, D, H, H, H, H, D, D, D, D, H];

    #[test]
    fn decodes_sb_projects_example_values() {
        let out = decode(
            PulseTrain::alternating(&EXAMPLE, Level::Mark),
            Tolerance::DEFAULT,
        )
        .unwrap();
        assert_eq!(out.value.address, 5);
        assert_eq!(out.value.command, 0x35);
        assert!(!out.value.toggle);
        assert!(!out.value.extended);
        assert_eq!(out.fit.pulses_checked, 19);
    }

    #[test]
    fn from_bits_extended() {
        // S1=1 S2=0 T=1 addr=0b11111 cmd=0b000001 -> command 0x41, extended.
        let bits: u16 = 0b1_0_1_11111_000001;
        let f = Rc5Frame::from_bits(bits);
        assert!(f.extended);
        assert!(f.toggle);
        assert_eq!(f.address, 31);
        assert_eq!(f.command, 0x41);
    }

    #[test]
    fn rejects_wrong_duration_and_short_input() {
        // The 3-half-bit space is not the last pulse, so it is not a trailing gap.
        let d = [H, 3 * H, H];
        assert_eq!(
            decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT),
            Err(DecodeError::TimingMismatch { index: 1 })
        );
        let d = [H, H, H];
        assert_eq!(
            decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn rejects_too_long() {
        let d = [H; 40];
        assert_eq!(
            decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT),
            Err(DecodeError::TooLong)
        );
    }
}
