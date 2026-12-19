//! NEC protocol decoder (receive-only).
//!
//! Timing from the public SB-Projects description
//! (<https://www.sbprojects.net/knowledge/ir/nec.php>, checked 2026-12-19): a 9 ms leader mark
//! and 4.5 ms space, then 32 pulse-distance bits sent LSB first — address, inverted address,
//! command, inverted command — each a 562.5 µs mark followed by a 562.5 µs space (logical 0,
//! 1.125 ms total) or a 1.6875 ms space (logical 1, 2.25 ms total), then a final 562.5 µs mark.
//! A held key sends repeat codes: 9 ms mark, 2.25 ms space, 562.5 µs mark. Extended NEC sends a
//! 16-bit address (low byte first) instead of address + inverse; the command inverse is kept.
//! SB-Projects rounds the unit to 560 µs; nominal values here are 562.5 µs rounded to whole µs.

use crate::error::DecodeError;
use crate::fit::{Fitted, Reader};
use crate::pulse::{Level, Pulse};
use crate::tolerance::Tolerance;

/// Leader mark (9 ms = 16 units).
pub const LEADER_MARK_US: u32 = 9000;
/// Leader space of a data frame (4.5 ms = 8 units).
pub const LEADER_SPACE_US: u32 = 4500;
/// Leader space of a repeat code (2.25 ms = 4 units).
pub const REPEAT_SPACE_US: u32 = 2250;
/// Bit mark and logical-0 space (562.5 µs, rounded).
pub const UNIT_US: u32 = 563;
/// Logical-1 space (3 units = 1687.5 µs, rounded).
pub const ONE_SPACE_US: u32 = 1688;
/// Data bits per frame.
pub const BITS: u32 = 32;

/// Classification of a decoded 32-bit NEC payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NecKind {
    /// Address and command each followed by their bitwise inverse.
    Standard,
    /// Command inverse correct, address bytes are not inverses: 16-bit extended address.
    ExtendedAddress,
    /// The command byte is not followed by its inverse. Some vendors deviate from the public
    /// description; the frame is reported but its integrity is not confirmed.
    CommandCheckFailed,
}

/// A decoded NEC data frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NecFrame {
    /// The 32 received bits; bit `i` is the `i`-th bit received.
    pub raw: u32,
    /// 8-bit address (`Standard`) or 16-bit address `byte0 | byte1 << 8` (other kinds).
    pub address: u16,
    /// Command byte (third byte received).
    pub command: u8,
    /// Integrity classification.
    pub kind: NecKind,
}

impl NecFrame {
    /// Interprets 32 received bits (bit `i` = `i`-th bit on air).
    #[must_use]
    pub fn from_raw(raw: u32) -> Self {
        let [address, address_inv, command, command_inv] = raw.to_le_bytes();
        let kind = if command_inv != !command {
            NecKind::CommandCheckFailed
        } else if address_inv == !address {
            NecKind::Standard
        } else {
            NecKind::ExtendedAddress
        };
        let address = match kind {
            NecKind::Standard => u16::from(address),
            NecKind::ExtendedAddress | NecKind::CommandCheckFailed => {
                u16::from_le_bytes([address, address_inv])
            }
        };
        Self {
            raw,
            address,
            command,
            kind,
        }
    }

    /// `true` unless the command inverse check failed.
    #[must_use]
    pub const fn integrity_ok(&self) -> bool {
        !matches!(self.kind, NecKind::CommandCheckFailed)
    }
}

/// A decoded NEC message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NecMessage {
    /// A full data frame.
    Frame(NecFrame),
    /// A repeat code (key held).
    Repeat,
}

/// Decodes one NEC frame or repeat code.
///
/// `pulses` should contain one frame (see [`crate::frames`]); leading spaces and one trailing
/// space are ignored. Pass the pulses through [`crate::Deglitch`] first when the capture may
/// contain glitches.
///
/// # Errors
///
/// [`DecodeError`] describing the first deviation from the protocol.
pub fn decode<I: IntoIterator<Item = Pulse>>(
    pulses: I,
    tolerance: Tolerance,
) -> Result<Fitted<NecMessage>, DecodeError> {
    let mut r = Reader::new(pulses.into_iter(), tolerance);
    if r.is_empty() {
        return Err(DecodeError::Empty);
    }
    r.expect(Level::Mark, LEADER_MARK_US).map_err(leader)?;
    let leader_space = r
        .classify(Level::Space, &[LEADER_SPACE_US, REPEAT_SPACE_US])
        .map_err(leader)?;
    if leader_space == 1 {
        r.expect(Level::Mark, UNIT_US)?;
        let fit = r.finish()?;
        return Ok(Fitted::new(NecMessage::Repeat, fit));
    }
    let mut raw: u32 = 0;
    for bit in 0..BITS {
        r.expect(Level::Mark, UNIT_US)?;
        if r.classify(Level::Space, &[UNIT_US, ONE_SPACE_US])? == 1 {
            raw |= 1u32 << bit;
        }
    }
    r.expect(Level::Mark, UNIT_US)?;
    let fit = r.finish()?;
    Ok(Fitted::new(NecMessage::Frame(NecFrame::from_raw(raw)), fit))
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

    /// Test fixture only: lays out `raw` with nominal NEC timing.
    fn frame(raw: u32) -> Vec<Pulse> {
        let mut v = Vec::new();
        v.push(Pulse::mark(LEADER_MARK_US));
        v.push(Pulse::space(LEADER_SPACE_US));
        for bit in 0..32 {
            v.push(Pulse::mark(UNIT_US));
            let one = raw & (1 << bit) != 0;
            v.push(Pulse::space(if one { ONE_SPACE_US } else { UNIT_US }));
        }
        v.push(Pulse::mark(UNIT_US));
        v
    }

    #[test]
    fn from_raw_kinds() {
        // Bytes on air: 0x59, 0xA6, 0x16, 0xE9 -> little-endian u32 0xE916_A659.
        let f = NecFrame::from_raw(0xE916_A659);
        assert_eq!(f.kind, NecKind::Standard);
        assert_eq!(f.address, 0x59);
        assert_eq!(f.command, 0x16);
        // Extended address 0x1234 (bytes 0x34, 0x12), command 0x16/0xE9.
        let f = NecFrame::from_raw(0xE916_1234);
        assert_eq!(f.kind, NecKind::ExtendedAddress);
        assert_eq!(f.address, 0x1234);
        // Broken command inverse.
        let f = NecFrame::from_raw(0x0016_A659);
        assert_eq!(f.kind, NecKind::CommandCheckFailed);
        assert!(!f.integrity_ok());
    }

    #[test]
    fn decodes_nominal_frame() {
        let p = frame(0xE916_A659);
        let out = decode(PulseTrain::from_pulses(&p), Tolerance::DEFAULT).unwrap();
        match out.value {
            NecMessage::Frame(f) => {
                assert_eq!(f.address, 0x59);
                assert_eq!(f.command, 0x16);
            }
            NecMessage::Repeat => panic!("expected frame"),
        }
        // 2 leader + 64 bit pulses + 1 stop mark.
        assert_eq!(out.fit.pulses_checked, 67);
        assert_eq!(out.fit.max_deviation_permille, 0);
    }

    #[test]
    fn decodes_repeat_with_trailing_gap() {
        let p = [
            Pulse::mark(9000),
            Pulse::space(2250),
            Pulse::mark(560),
            Pulse::space(96_000),
        ];
        let out = decode(PulseTrain::from_pulses(&p), Tolerance::DEFAULT).unwrap();
        assert_eq!(out.value, NecMessage::Repeat);
        assert_eq!(out.fit.pulses_checked, 3);
    }

    #[test]
    fn rejects_bad_leader_and_truncation() {
        let p = [Pulse::mark(2400), Pulse::space(600)];
        assert_eq!(
            decode(PulseTrain::from_pulses(&p), Tolerance::DEFAULT),
            Err(DecodeError::LeaderMismatch)
        );
        let p = frame(0);
        let cut = &p[..40];
        assert_eq!(
            decode(PulseTrain::from_pulses(cut), Tolerance::DEFAULT),
            Err(DecodeError::Truncated)
        );
        assert_eq!(
            decode(PulseTrain::from_pulses(&[]), Tolerance::DEFAULT),
            Err(DecodeError::Empty)
        );
    }

    #[test]
    fn rejects_trailing_pulses() {
        let mut p = frame(0xE916_A659);
        p.push(Pulse::space(40_000));
        p.push(Pulse::mark(9000));
        assert_eq!(
            decode(PulseTrain::from_pulses(&p), Tolerance::DEFAULT),
            Err(DecodeError::TrailingPulses { index: 68 })
        );
    }
}
