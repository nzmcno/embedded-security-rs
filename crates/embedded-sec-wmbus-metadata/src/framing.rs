//! Frame formats, CRCs and a cursor that skips the CRC bytes.

use crate::Error;

/// Length of the first block: L, C, manufacturer, address.
const FIRST_BLOCK: usize = 10;
/// Data bytes per later block in format A.
const BLOCK_A: usize = 16;
/// Length of a CRC.
const CRC_LEN: usize = 2;
/// Data bytes that the first CRC of format B covers.
const FIRST_PART_B: usize = 126;

/// How the received bytes are framed. The caller knows this from its radio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Framing {
    /// Frame format A with its CRCs.
    FormatA,
    /// Frame format B with its CRCs.
    FormatB,
    /// The receiver removed the CRCs. The length byte counts the bytes that
    /// follow it.
    CrcRemoved,
    /// Not known. Only the first ten bytes are read, because they are the same
    /// in all formats, and the protection stays unknown.
    Unknown,
}

/// What is known about the CRCs of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CrcStatus {
    /// All CRCs were checked and are right.
    Valid,
    /// The receiver removed them. This crate checked nothing.
    RemovedByReceiver,
    /// Not checked, or wrong. See the findings.
    NotChecked,
}

/// CRC-16/EN-13757: polynomial 0x3D65, start value 0, not reflected, inverted
/// at the end. It detects transmission errors, not manipulation.
#[must_use]
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc = 0u16;
    for byte in data {
        crc ^= u16::from(*byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 == 0 { crc << 1 } else { (crc << 1) ^ 0x3D65 };
        }
    }
    !crc
}

/// Finds the framing by the CRCs.
///
/// Returns [`Framing::FormatA`] or [`Framing::FormatB`] if the length and all
/// CRCs fit, otherwise [`Framing::Unknown`]. It never returns
/// [`Framing::CrcRemoved`]: a frame without CRCs looks the same as a damaged
/// frame of format B.
#[must_use]
pub fn probe_framing(frame: &[u8]) -> Framing {
    if open_a(frame).is_ok() {
        Framing::FormatA
    } else if open_b(frame).is_ok() {
        Framing::FormatB
    } else {
        Framing::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    Plain,
    A,
    B,
}

/// The bytes of a frame without its CRCs, addressed by logical position.
#[derive(Clone, Copy)]
struct Body<'a> {
    raw: &'a [u8],
    layout: Layout,
    len: usize,
}

impl Body<'_> {
    fn byte(&self, index: usize) -> Option<u8> {
        if index >= self.len {
            return None;
        }
        // `index` is below 256 here, so none of this can overflow.
        let at = match self.layout {
            Layout::Plain => index,
            Layout::A if index < FIRST_BLOCK => index,
            Layout::A => {
                let rest = index - FIRST_BLOCK;
                FIRST_BLOCK + CRC_LEN + rest / BLOCK_A * (BLOCK_A + CRC_LEN) + rest % BLOCK_A
            }
            Layout::B if index < FIRST_PART_B => index,
            Layout::B => index + CRC_LEN,
        };
        self.raw.get(at).copied()
    }
}

/// A frame whose length and CRCs are in order.
pub(crate) struct Opened<'a> {
    pub(crate) cursor: Cursor<'a>,
    pub(crate) crc: CrcStatus,
    /// Bytes behind the end of the frame.
    pub(crate) trailing: usize,
}

pub(crate) fn open(frame: &[u8], framing: Framing) -> Result<Opened<'_>, Error> {
    match framing {
        Framing::FormatA => open_a(frame),
        Framing::FormatB => open_b(frame),
        Framing::CrcRemoved => {
            if probe_framing(frame) != Framing::Unknown {
                return Err(Error::FramingContradicted);
            }
            let length = length_byte(frame, FIRST_BLOCK)?;
            let total = 1 + usize::from(length);
            let raw = cut(frame, total)?;
            Ok(opened(raw, Layout::Plain, total, CrcStatus::RemovedByReceiver, frame.len()))
        }
        Framing::Unknown => {
            let raw = cut(frame, FIRST_BLOCK)?;
            Ok(opened(raw, Layout::Plain, FIRST_BLOCK, CrcStatus::NotChecked, FIRST_BLOCK))
        }
    }
}

fn opened(raw: &[u8], layout: Layout, len: usize, crc: CrcStatus, input: usize) -> Opened<'_> {
    Opened {
        cursor: Cursor { body: Body { raw, layout, len }, pos: 0, end: len },
        crc,
        trailing: input.saturating_sub(raw.len()),
    }
}

/// The length byte, if it is at least `minimum`.
fn length_byte(frame: &[u8], minimum: usize) -> Result<u8, Error> {
    let length = *frame.first().ok_or(Error::Empty)?;
    if usize::from(length) < minimum {
        return Err(Error::LengthField(length));
    }
    Ok(length)
}

fn cut(frame: &[u8], total: usize) -> Result<&[u8], Error> {
    if frame.is_empty() {
        return Err(Error::Empty);
    }
    frame.get(..total).ok_or(Error::Truncated { needed: total, present: frame.len() })
}

fn open_a(frame: &[u8]) -> Result<Opened<'_>, Error> {
    // Nine more bytes of the first block and the CI field.
    let length = usize::from(length_byte(frame, FIRST_BLOCK)?);
    let blocks = (length + 1 - FIRST_BLOCK).div_ceil(BLOCK_A);
    let total = 1 + length + CRC_LEN + CRC_LEN * blocks;
    let raw = cut(frame, total)?;
    let (first, rest) = raw
        .split_at_checked(FIRST_BLOCK + CRC_LEN)
        .ok_or(Error::Truncated { needed: total, present: raw.len() })?;
    check_block(first, 0)?;
    let mut number = 1u8;
    for block in rest.chunks(BLOCK_A + CRC_LEN) {
        check_block(block, number)?;
        number = number.saturating_add(1);
    }
    Ok(opened(raw, Layout::A, 1 + length, CrcStatus::Valid, frame.len()))
}

fn open_b(frame: &[u8]) -> Result<Opened<'_>, Error> {
    // As for format A, and one CRC, which the length byte counts here.
    let length = length_byte(frame, FIRST_BLOCK + CRC_LEN)?;
    let total = 1 + usize::from(length);
    let first_end = FIRST_PART_B + CRC_LEN;
    // The part behind the first CRC holds at least one byte and its own CRC.
    if total > first_end && total <= first_end + CRC_LEN {
        return Err(Error::LengthField(length));
    }
    let raw = cut(frame, total)?;
    let len = match raw.split_at_checked(first_end) {
        Some((first, second)) if !second.is_empty() => {
            check_block(first, 0)?;
            check_block(second, 1)?;
            total - 2 * CRC_LEN
        }
        _ => {
            check_block(raw, 0)?;
            total - CRC_LEN
        }
    };
    Ok(opened(raw, Layout::B, len, CrcStatus::Valid, frame.len()))
}

/// Checks a block that ends with its CRC, high byte first.
fn check_block(block: &[u8], number: u8) -> Result<(), Error> {
    match block.split_last_chunk::<CRC_LEN>() {
        Some((data, stored)) if crc16(data) == u16::from_be_bytes(*stored) => Ok(()),
        _ => Err(Error::CrcMismatch { block: number }),
    }
}

/// Reads forward through a frame and never past its end.
#[derive(Clone, Copy)]
pub(crate) struct Cursor<'a> {
    body: Body<'a>,
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) const fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    /// The byte `offset` positions ahead, without moving.
    pub(crate) fn peek(&self, offset: usize) -> Option<u8> {
        let at = self.pos.checked_add(offset)?;
        if at < self.end {
            self.body.byte(at)
        } else {
            None
        }
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let byte = self.peek(0).ok_or(Error::HeaderTruncated)?;
        self.pos += 1;
        Ok(byte)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        for slot in &mut out {
            *slot = self.u8()?;
        }
        Ok(out)
    }

    pub(crate) fn u16_le(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    pub(crate) fn u32_le(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    /// Takes the next `count` bytes as a cursor of their own.
    pub(crate) fn split(&mut self, count: usize) -> Result<Self, Error> {
        if count > self.remaining() {
            return Err(Error::HeaderTruncated);
        }
        let end = self.pos + count;
        let head = Self { end, ..*self };
        self.pos = end;
        Ok(head)
    }

    /// Drops `count` bytes at the end. `false` if there are not that many.
    pub(crate) fn drop_tail(&mut self, count: usize) -> bool {
        if count > self.remaining() {
            return false;
        }
        self.end -= count;
        true
    }

    /// The bytes that are left.
    pub(crate) fn bytes(self) -> impl Iterator<Item = u8> + 'a {
        (self.pos..self.end).filter_map(move |at| self.body.byte(at))
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use super::{open, Cursor, Framing};
    use std::vec::Vec;

    /// Calls `check` with a cursor over `bytes`, behind a link header.
    pub(crate) fn with_cursor<T>(bytes: &[u8], check: impl FnOnce(Cursor<'_>) -> T) -> T {
        let mut frame: Vec<u8> = std::vec![0u8; 10];
        frame.extend_from_slice(bytes);
        frame[0] = u8::try_from(frame.len() - 1).expect("short test input");
        let Ok(mut opened) = open(&frame, Framing::CrcRemoved) else {
            panic!("test input must open");
        };
        let _ = opened.cursor.split(10);
        check(opened.cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Logical bytes 0, 1, 2, ... with the right length byte for `len` bytes.
    fn logical(len: usize) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        bytes[0] = u8::try_from(len - 1).unwrap();
        bytes
    }

    fn push_block(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(data);
        out.extend_from_slice(&crc16(data).to_be_bytes());
    }

    fn format_a(logical: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        push_block(&mut out, &logical[..10]);
        for block in logical[10..].chunks(16) {
            push_block(&mut out, block);
        }
        out
    }

    fn format_b(logical: &[u8]) -> Vec<u8> {
        let mut data = logical.to_vec();
        let crcs = if data.len() > 126 { 4 } else { 2 };
        data[0] = u8::try_from(data.len() + crcs - 1).unwrap();
        let mut out = Vec::new();
        push_block(&mut out, &data[..data.len().min(126)]);
        if data.len() > 126 {
            push_block(&mut out, &data[126..]);
        }
        out
    }

    fn read(frame: &[u8], framing: Framing) -> Result<Vec<u8>, Error> {
        open(frame, framing).map(|o| o.cursor.bytes().collect())
    }

    #[test]
    fn crc_known_answers() {
        // Check value of the CRC catalogue.
        assert_eq!(crc16(b"123456789"), 0xC2B7);
        // Nothing, or zeros: the register stays 0 and is inverted.
        assert_eq!(crc16(&[]), 0xFFFF);
        assert_eq!(crc16(&[0x00]), 0xFFFF);
        // 0x01: after seven shifts the register is 0x8000, the eighth shift
        // leaves the polynomial 0x3D65. Inverted: 0xC29A.
        assert_eq!(crc16(&[0x01]), 0xC29A);
    }

    #[test]
    fn format_a_round_trip_at_block_borders() {
        for len in [11, 25, 26, 27, 41, 42, 43, 256] {
            let bytes = logical(len);
            let frame = format_a(&bytes);
            assert_eq!(read(&frame, Framing::FormatA).unwrap(), bytes, "len {len}");
            assert_eq!(probe_framing(&frame), Framing::FormatA);
        }
        // L = 255: 16 blocks after the first one, 1 + 255 + 2 + 32 bytes.
        assert_eq!(format_a(&logical(256)).len(), 290);
        // L = 46 as in the length example of the specification: 55 bytes.
        assert_eq!(format_a(&logical(47)).len(), 55);
    }

    #[test]
    fn format_b_round_trip_at_the_second_crc() {
        // 252 logical bytes and two CRCs give the longest frame, L = 255.
        for len in [11, 125, 126, 127, 128, 252] {
            let bytes = logical(len);
            let frame = format_b(&bytes);
            let back = read(&frame, Framing::FormatB).unwrap();
            assert_eq!(back.len(), len);
            assert_eq!(back[1..], bytes[1..], "len {len}");
            assert_eq!(probe_framing(&frame), Framing::FormatB);
        }
    }

    /// Written out, so it does not depend on the helpers above. Layout from ST
    /// AN4772 Tables 6 and 7: no CRC behind the address, one CRC at the end,
    /// and L counts it (12 bytes behind L).
    #[test]
    fn format_b_frame_by_hand() {
        // The register after each byte, calculated by hand: 23D9, 4896, 5E85,
        // 854E, C1F8, 823F, 3FA6, 4D12, 0CEF, 7EE2, 6D5E. Inverted: 92A1.
        let frame = [
            0x0C, 0x44, 0x21, 0x04, 0x01, 0x00, 0x00, 0x00, 0x01, 0x07, 0x78, 0x92, 0xA1,
        ];
        assert_eq!(read(&frame, Framing::FormatB).unwrap(), frame[..11]);
        assert_eq!(probe_framing(&frame), Framing::FormatB);
    }

    #[test]
    fn format_b_impossible_totals() {
        for length in [128u8, 129] {
            let mut frame = std::vec![0u8; usize::from(length) + 1];
            frame[0] = length;
            assert_eq!(read(&frame, Framing::FormatB), Err(Error::LengthField(length)));
        }
    }

    #[test]
    fn every_wrong_bit_is_found() {
        let frame = format_a(&logical(30));
        // Without the length byte: changing that changes the expected length.
        for at in 1..frame.len() {
            let mut bad = frame.clone();
            bad[at] ^= 0x10;
            let block = if at < 12 { 0 } else { u8::try_from((at - 12) / 18 + 1).unwrap() };
            assert_eq!(read(&bad, Framing::FormatA), Err(Error::CrcMismatch { block }));
        }
    }

    #[test]
    fn length_and_truncation() {
        assert_eq!(read(&[], Framing::FormatA), Err(Error::Empty));
        assert_eq!(read(&[], Framing::FormatB), Err(Error::Empty));
        assert_eq!(read(&[], Framing::CrcRemoved), Err(Error::Empty));
        assert_eq!(read(&[], Framing::Unknown), Err(Error::Empty));
        assert_eq!(read(&[9; 40], Framing::FormatA), Err(Error::LengthField(9)));
        assert_eq!(read(&[11; 40], Framing::FormatB), Err(Error::LengthField(11)));
        assert_eq!(read(&[9; 40], Framing::CrcRemoved), Err(Error::LengthField(9)));
        let frame = format_a(&logical(30));
        assert_eq!(
            read(&frame[..frame.len() - 1], Framing::FormatA),
            Err(Error::Truncated { needed: 36, present: 35 })
        );
    }

    #[test]
    fn removed_crcs_are_not_believed_if_they_are_there() {
        for frame in [format_a(&logical(30)), format_b(&logical(30))] {
            assert_eq!(read(&frame, Framing::CrcRemoved), Err(Error::FramingContradicted));
        }
    }

    #[test]
    fn trailing_bytes_are_counted() {
        let mut frame = format_a(&logical(20));
        frame.extend_from_slice(&[0xEE; 3]);
        assert_eq!(open(&frame, Framing::FormatA).map(|o| o.trailing), Ok(3));
        assert_eq!(open(&[0x50; 40], Framing::Unknown).map(|o| o.trailing), Ok(0));
    }

    #[test]
    fn cursor_stays_inside() {
        testing::with_cursor(&[1, 2, 3, 4, 5], |mut c| {
            assert_eq!(c.remaining(), 5);
            let mut head = c.split(2).unwrap();
            assert_eq!(head.u16_le(), Ok(0x0201));
            assert_eq!(head.u8(), Err(Error::HeaderTruncated));
            assert_eq!(c.peek(0), Some(3));
            assert_eq!(c.peek(3), None);
            assert_eq!(c.peek(usize::MAX), None);
            assert!(c.split(4).is_err());
            assert!(!c.drop_tail(4));
            assert!(c.drop_tail(1));
            assert_eq!(c.bytes().collect::<Vec<u8>>(), [3, 4]);
        });
    }
}
