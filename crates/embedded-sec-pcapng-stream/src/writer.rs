//! Minimal pcapng writer into caller-provided buffers.
//!
//! All blocks are written in **little-endian** byte order (a documented,
//! fixed choice; the SHB byte-order magic tells readers so). Every function
//! writes exactly one complete block at the start of `out` and returns the
//! number of octets written; nothing is written if `out` is too small
//! (`Error::BufferTooSmall { needed }`). Padding octets are written as zero
//! (draft-ietf-opsawg-pcapng-06, section 3.6.2).

use crate::blocks::{BLOCK_TYPE_EPB, BLOCK_TYPE_IDB, BLOCK_TYPE_SHB};
use crate::endian::{pad4, BYTE_ORDER_MAGIC};
use crate::options::{IF_TSRESOL, OPT_ENDOFOPT};
use crate::time::TsResolution;
use crate::Error;

/// Length of the SHB written by [`write_section_header`].
pub const SECTION_HEADER_LEN: usize = 28;
/// Length of an IDB without options.
const IDB_BASE_LEN: usize = 20;
/// `if_tsresol` option (4 header + 1 value + 3 pad) plus `opt_endofopt` (4).
const TSRESOL_OPTIONS_LEN: usize = 12;
/// EPB length without packet data and options.
const EPB_BASE_LEN: usize = 32;

/// Sequential little-endian writer over a buffer whose size was checked.
struct Out<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Out<'a> {
    /// Checks that `out` can hold `needed` octets and returns a writer over
    /// exactly that region.
    fn new(out: &'a mut [u8], needed: usize) -> Result<Self, Error> {
        let buf = out.get_mut(..needed).ok_or(Error::BufferTooSmall { needed })?;
        Ok(Self { buf, pos: 0 })
    }

    fn bytes(&mut self, b: &[u8]) -> Result<(), Error> {
        let end = self.pos.checked_add(b.len()).ok_or(Error::LengthOverflow)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(Error::BufferTooSmall { needed: end })?;
        dst.copy_from_slice(b);
        self.pos = end;
        Ok(())
    }

    fn zeros(&mut self, n: usize) -> Result<(), Error> {
        let end = self.pos.checked_add(n).ok_or(Error::LengthOverflow)?;
        let dst = self.buf.get_mut(self.pos..end).ok_or(Error::BufferTooSmall { needed: end })?;
        dst.fill(0);
        self.pos = end;
        Ok(())
    }

    fn u16(&mut self, v: u16) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }

    fn u32(&mut self, v: u32) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }

    fn u64(&mut self, v: u64) -> Result<(), Error> {
        self.bytes(&v.to_le_bytes())
    }

    /// Returns the number of octets written, checking it matches the plan.
    fn finish(self, expected: usize) -> Result<usize, Error> {
        if self.pos == expected {
            Ok(self.pos)
        } else {
            // Internal invariant; reported instead of panicking.
            Err(Error::LengthOverflow)
        }
    }
}

/// Converts a planned block length to the 32-bit field.
fn len32(n: usize) -> Result<u32, Error> {
    u32::try_from(n).map_err(|_| Error::LengthOverflow)
}

/// Writes a little-endian Section Header Block: version 1.0, Section Length
/// -1 (unspecified), no options. Returns [`SECTION_HEADER_LEN`].
pub fn write_section_header(out: &mut [u8]) -> Result<usize, Error> {
    let total = SECTION_HEADER_LEN;
    let total32 = len32(total)?;
    let mut w = Out::new(out, total)?;
    w.u32(BLOCK_TYPE_SHB)?;
    w.u32(total32)?;
    w.u32(BYTE_ORDER_MAGIC)?;
    w.u16(1)?; // major
    w.u16(0)?; // minor
    w.u64(u64::MAX)?; // -1: section length unspecified
    w.u32(total32)?;
    w.finish(total)
}

/// Encoded length of an IDB written by [`write_interface_description`].
#[must_use]
pub const fn interface_description_len(ts_resolution: Option<TsResolution>) -> usize {
    match ts_resolution {
        Some(_) => IDB_BASE_LEN + TSRESOL_OPTIONS_LEN,
        None => IDB_BASE_LEN,
    }
}

/// Writes an Interface Description Block.
///
/// With `ts_resolution = Some(r)` an `if_tsresol` option and `opt_endofopt`
/// are written; otherwise no options (readers then assume microseconds).
/// Returns [`Error::InvalidArgument`] if the exponent exceeds 127.
pub fn write_interface_description(
    out: &mut [u8],
    link_type: u16,
    snap_len: u32,
    ts_resolution: Option<TsResolution>,
) -> Result<usize, Error> {
    let resol_byte = match ts_resolution {
        Some(r) => Some(r.to_byte().ok_or(Error::InvalidArgument)?),
        None => None,
    };
    let total = interface_description_len(ts_resolution);
    let total32 = len32(total)?;
    let mut w = Out::new(out, total)?;
    w.u32(BLOCK_TYPE_IDB)?;
    w.u32(total32)?;
    w.u16(link_type)?;
    w.u16(0)?; // reserved
    w.u32(snap_len)?;
    if let Some(b) = resol_byte {
        w.u16(IF_TSRESOL)?;
        w.u16(1)?;
        w.bytes(&[b])?;
        w.zeros(3)?;
        w.u16(OPT_ENDOFOPT)?;
        w.u16(0)?;
    }
    w.u32(total32)?;
    w.finish(total)
}

/// Encoded length of an EPB carrying `data_len` octets (no options), or
/// `None` if it would not fit the 32-bit length field.
#[must_use]
pub fn enhanced_packet_len(data_len: usize) -> Option<usize> {
    let total = EPB_BASE_LEN.checked_add(pad4(data_len)?)?;
    u32::try_from(total).ok()?;
    Some(total)
}

/// Writes an Enhanced Packet Block without options.
///
/// `timestamp` is in units of the interface's `if_tsresol` (as written by
/// [`write_interface_description`]); it is split into upper/lower 32-bit
/// words. `original_len` must be >= `data.len()` ([`Error::InvalidArgument`]
/// otherwise); `data.len()` must fit in `u32` ([`Error::LengthOverflow`]).
/// The interface ID is not checked here: callers must have written the
/// matching IDB in the same section.
pub fn write_enhanced_packet(
    out: &mut [u8],
    interface_id: u32,
    timestamp: u64,
    original_len: u32,
    data: &[u8],
) -> Result<usize, Error> {
    let captured_len = u32::try_from(data.len()).map_err(|_| Error::LengthOverflow)?;
    if original_len < captured_len {
        return Err(Error::InvalidArgument);
    }
    let total = enhanced_packet_len(data.len()).ok_or(Error::LengthOverflow)?;
    let total32 = len32(total)?;
    let padding = pad4(data.len()).ok_or(Error::LengthOverflow)?.saturating_sub(data.len());
    let mut w = Out::new(out, total)?;
    w.u32(BLOCK_TYPE_EPB)?;
    w.u32(total32)?;
    w.u32(interface_id)?;
    // Upper then lower 32 bits (draft 4.3); truncation is intended.
    w.u32((timestamp >> 32) as u32)?;
    w.u32(timestamp as u32)?;
    w.u32(captured_len)?;
    w.u32(original_len)?;
    w.bytes(data)?;
    w.zeros(padding)?;
    w.u32(total32)?;
    w.finish(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shb_known_answer() {
        // Hand-derived from draft 4.1 field layout, little endian.
        let expected: [u8; 28] = [
            0x0A, 0x0D, 0x0D, 0x0A, // block type
            0x1C, 0x00, 0x00, 0x00, // total length 28
            0x4D, 0x3C, 0x2B, 0x1A, // byte-order magic
            0x01, 0x00, 0x00, 0x00, // version 1.0
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // section length -1
            0x1C, 0x00, 0x00, 0x00, // trailing length
        ];
        let mut out = [0xEEu8; 40];
        assert_eq!(write_section_header(&mut out), Ok(28));
        assert_eq!(&out[..28], &expected);
        assert_eq!(out[28], 0xEE, "must not write past the block");
    }

    #[test]
    fn shb_buffer_boundaries() {
        let mut out = [0u8; 27];
        assert_eq!(write_section_header(&mut out), Err(Error::BufferTooSmall { needed: 28 }));
        let mut out = [0u8; 28];
        assert_eq!(write_section_header(&mut out), Ok(28));
        assert_eq!(write_section_header(&mut []), Err(Error::BufferTooSmall { needed: 28 }));
    }

    #[test]
    fn idb_known_answer_with_tsresol() {
        let mut out = [0xEEu8; 32];
        assert_eq!(write_interface_description(&mut out, 1, 65_535, Some(TsResolution::NANOSECONDS)), Ok(32));
        let expected: [u8; 32] = [
            0x01, 0x00, 0x00, 0x00, // type IDB
            0x20, 0x00, 0x00, 0x00, // total 32
            0x01, 0x00, 0x00, 0x00, // link type 1, reserved
            0xFF, 0xFF, 0x00, 0x00, // snaplen 65535
            0x09, 0x00, 0x01, 0x00, // if_tsresol, length 1
            0x09, 0x00, 0x00, 0x00, // value 9 + padding
            0x00, 0x00, 0x00, 0x00, // opt_endofopt
            0x20, 0x00, 0x00, 0x00, // trailing 32
        ];
        assert_eq!(out, expected);
    }

    #[test]
    fn idb_without_options_and_invalid_exponent() {
        let mut out = [0u8; 20];
        assert_eq!(write_interface_description(&mut out, 105, 0, None), Ok(20));
        assert_eq!(&out[16..20], &[20, 0, 0, 0]);
        let mut out = [0u8; 64];
        assert_eq!(
            write_interface_description(&mut out, 1, 0, Some(TsResolution::DecimalExponent(200))),
            Err(Error::InvalidArgument)
        );
        let mut small = [0u8; 31];
        assert_eq!(
            write_interface_description(&mut small, 1, 0, Some(TsResolution::MICROSECONDS)),
            Err(Error::BufferTooSmall { needed: 32 })
        );
    }

    #[test]
    fn epb_padding_and_lengths() {
        for (n, total) in [(0usize, 32usize), (1, 36), (3, 36), (4, 36), (5, 40)] {
            assert_eq!(enhanced_packet_len(n), Some(total));
            let data = [0xABu8; 5];
            let mut out = [0xEEu8; 48];
            let written = write_enhanced_packet(&mut out, 0, 0x0000_0001_0000_0002, 60, &data[..n]).unwrap();
            assert_eq!(written, total);
            // Timestamp upper word 1, lower word 2.
            assert_eq!(&out[12..16], &[1, 0, 0, 0]);
            assert_eq!(&out[16..20], &[2, 0, 0, 0]);
            // Padding is zero.
            for b in &out[28 + n..total - 4] {
                assert_eq!(*b, 0);
            }
            assert_eq!(&out[total - 4..total], &u32::try_from(total).unwrap().to_le_bytes());
        }
    }

    #[test]
    fn epb_argument_checks() {
        let mut out = [0u8; 64];
        assert_eq!(write_enhanced_packet(&mut out, 0, 0, 3, &[1, 2, 3, 4]), Err(Error::InvalidArgument));
        let mut out = [0u8; 35];
        assert_eq!(
            write_enhanced_packet(&mut out, 0, 0, 4, &[1, 2, 3, 4]),
            Err(Error::BufferTooSmall { needed: 36 })
        );
        assert_eq!(enhanced_packet_len(usize::MAX), None);
    }
}
