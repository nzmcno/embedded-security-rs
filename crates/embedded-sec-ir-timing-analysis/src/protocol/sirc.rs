//! Sony SIRC decoder (receive-only).
//!
//! Timing from the public SB-Projects description
//! (<https://www.sbprojects.net/knowledge/ir/sirc.php>, checked 2026-12-19): a 2.4 ms start
//! mark and 0.6 ms space, then pulse-width bits sent LSB first — a 1.2 ms mark is a 1, a
//! 0.6 ms mark is a 0 — separated by 0.6 ms spaces. 12-bit messages carry 7 command + 5
//! address bits, 15-bit messages 7 command + 8 address bits, 20-bit messages 7 command +
//! 5 address + 8 extended bits.

use crate::error::DecodeError;
use crate::fit::{Fitted, Reader};
use crate::pulse::{Level, Pulse};
use crate::tolerance::Tolerance;

/// Start mark (2.4 ms = 4 units).
pub const LEADER_MARK_US: u32 = 2400;
/// Unit: separator spaces and logical-0 marks (0.6 ms).
pub const UNIT_US: u32 = 600;
/// Logical-1 mark (1.2 ms).
pub const ONE_MARK_US: u32 = 1200;
/// Longest defined message.
pub const MAX_BITS: u8 = 20;

/// Message length variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SircVariant {
    /// 7 command + 5 address bits.
    Bits12,
    /// 7 command + 8 address bits.
    Bits15,
    /// 7 command + 5 address + 8 extended bits.
    Bits20,
}

/// A decoded SIRC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SircFrame {
    /// Length variant.
    pub variant: SircVariant,
    /// 7-bit command.
    pub command: u8,
    /// 5- or 8-bit address.
    pub address: u8,
    /// 8 extended bits (20-bit variant only).
    pub extended: Option<u8>,
}

impl SircFrame {
    /// Interprets `bits` received bits (LSB first in `raw`). Returns `None` for bit counts
    /// other than 12, 15 or 20.
    #[must_use]
    pub fn from_raw(raw: u32, bits: u8) -> Option<Self> {
        // Masks keep every value within u8, so the narrowing casts are lossless.
        let command = (raw & 0x7F) as u8;
        match bits {
            12 => Some(Self {
                variant: SircVariant::Bits12,
                command,
                address: ((raw >> 7) & 0x1F) as u8,
                extended: None,
            }),
            15 => Some(Self {
                variant: SircVariant::Bits15,
                command,
                address: ((raw >> 7) & 0xFF) as u8,
                extended: None,
            }),
            20 => Some(Self {
                variant: SircVariant::Bits20,
                command,
                address: ((raw >> 7) & 0x1F) as u8,
                extended: Some(((raw >> 12) & 0xFF) as u8),
            }),
            _ => None,
        }
    }
}

/// Decodes one SIRC message.
///
/// Leading spaces and one trailing space (the gap after the last bit) are ignored.
///
/// # Errors
///
/// [`DecodeError`] describing the first deviation from the protocol;
/// [`DecodeError::UnsupportedBitCount`] for a well-timed message of another length.
pub fn decode<I: IntoIterator<Item = Pulse>>(
    pulses: I,
    tolerance: Tolerance,
) -> Result<Fitted<SircFrame>, DecodeError> {
    let mut r = Reader::new(pulses.into_iter(), tolerance);
    if r.is_empty() {
        return Err(DecodeError::Empty);
    }
    r.expect(Level::Mark, LEADER_MARK_US).map_err(leader)?;
    r.expect(Level::Space, UNIT_US).map_err(leader)?;
    let mut raw: u32 = 0;
    let mut bits: u8 = 0;
    loop {
        let value = r.classify(Level::Mark, &[UNIT_US, ONE_MARK_US])?;
        if bits >= MAX_BITS {
            return Err(DecodeError::TooLong);
        }
        if value == 1 {
            raw |= 1u32 << bits;
        }
        bits += 1;
        match r.peek() {
            None => break,
            Some(p) if p.level == Level::Space => {
                let Some((index, space)) = r.take() else {
                    break;
                };
                if r.peek().is_none() {
                    // Trailing gap after the last bit.
                    break;
                }
                r.classify_pulse(index, space, &[UNIT_US])?;
            }
            Some(_) => {
                let index = r.take().map_or(u32::MAX, |(i, _)| i);
                return Err(DecodeError::UnexpectedLevel { index });
            }
        }
    }
    let frame = SircFrame::from_raw(raw, bits).ok_or(DecodeError::UnsupportedBitCount { bits })?;
    let fit = r.finish()?;
    Ok(Fitted::new(frame, fit))
}

fn leader(e: DecodeError) -> DecodeError {
    match e {
        DecodeError::TimingMismatch { .. } | DecodeError::UnexpectedLevel { .. } => {
            DecodeError::LeaderMismatch
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pulse::PulseTrain;
    use std::vec::Vec;

    /// Test fixture only: lays out `count` bits of `raw` with nominal SIRC timing.
    fn message(raw: u32, count: u8) -> Vec<u32> {
        let mut v = Vec::new();
        v.push(LEADER_MARK_US);
        v.push(UNIT_US);
        for bit in 0..count {
            v.push(if raw & (1 << bit) != 0 { ONE_MARK_US } else { UNIT_US });
            v.push(UNIT_US);
        }
        // Replace the last separator with a long trailing gap.
        if let Some(last) = v.last_mut() {
            *last = 30_000;
        }
        v
    }

    #[test]
    fn decodes_sb_projects_example_values() {
        // Address 1, command 19 (12-bit): raw = 19 | 1 << 7 = 147.
        let d = message(147, 12);
        let out = decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        assert_eq!(out.value.variant, SircVariant::Bits12);
        assert_eq!(out.value.command, 19);
        assert_eq!(out.value.address, 1);
        assert_eq!(out.value.extended, None);
        // Leader mark + space, 12 marks, 11 separators.
        assert_eq!(out.fit.pulses_checked, 25);
    }

    #[test]
    fn decodes_15_and_20_bit() {
        let d = message(0x7F | (0xAB << 7), 15);
        let out = decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        assert_eq!(out.value.variant, SircVariant::Bits15);
        assert_eq!(out.value.command, 0x7F);
        assert_eq!(out.value.address, 0xAB);

        let d = message(0x05 | (0x1A << 7) | (0xC3 << 12), 20);
        let out = decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT).unwrap();
        assert_eq!(out.value.variant, SircVariant::Bits20);
        assert_eq!(out.value.command, 0x05);
        assert_eq!(out.value.address, 0x1A);
        assert_eq!(out.value.extended, Some(0xC3));
    }

    #[test]
    fn rejects_unsupported_count_and_too_long() {
        let d = message(0, 13);
        assert_eq!(
            decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT),
            Err(DecodeError::UnsupportedBitCount { bits: 13 })
        );
        let d = message(0, 21);
        assert_eq!(
            decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT),
            Err(DecodeError::TooLong)
        );
    }

    #[test]
    fn rejects_nec_leader() {
        let d = [9000, 4500, 560];
        assert_eq!(
            decode(PulseTrain::alternating(&d, Level::Mark), Tolerance::DEFAULT),
            Err(DecodeError::LeaderMismatch)
        );
    }
}
