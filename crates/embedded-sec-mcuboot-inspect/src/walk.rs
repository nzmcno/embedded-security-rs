//! Locating the TLV area and walking its records the way MCUboot v2.5.0 does (`tlv.c`).

use core::fmt;

use crate::bytes::{u16_at, u32_at, u8_at};
use crate::context::Context;
use crate::header::{Content, Header, Version, HEADER_LEN};
use crate::tlv::{Tlv, TlvArea, TlvKind, TlvValue};
use crate::view::View;

const INFO_MAGIC: u16 = 0x6907;
const PROTECTED_INFO_MAGIC: u16 = 0x6908;
/// Size of an info header and of a record header.
const TLV_HEADER_LEN: u32 = 4;

/// Position of the TLV area. Offsets are relative to the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Layout {
    /// Start of the area, equal to the end of the image.
    pub(crate) start: u32,
    /// End of the protected area. Equal to `start` if there is none.
    pub(crate) protected_end: u32,
    /// End of the unprotected area.
    pub(crate) end: u32,
    /// Stated total of the unprotected area.
    pub(crate) unprotected_total: u16,
}

/// Why there is no usable TLV area.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LayoutError {
    HeaderSize(u16),
    Overflow,
    ExceedsSlot { end: u32, slot_size: u32 },
    Truncated { needed: u32 },
    Missing { offset: u32, magic: u16 },
    ProtectedSize { header: u16, area: u16 },
}

/// Finds the TLV area of an image whose header starts at `base`.
pub(crate) fn locate(
    data: &[u8],
    header: &Header,
    base: u32,
    slot_size: Option<u32>,
) -> Result<Layout, LayoutError> {
    if usize::from(header.header_size) < HEADER_LEN {
        return Err(LayoutError::HeaderSize(header.header_size));
    }
    let add = |a: u32, b: u32| a.checked_add(b).ok_or(LayoutError::Overflow);
    let info_at = |offset: u32| -> Result<(u16, u16), LayoutError> {
        let end = add(offset, TLV_HEADER_LEN)?;
        check_end(data, end, slot_size)?;
        u16_at(data, offset)
            .zip(u16_at(data, add(offset, 2)?))
            .ok_or(LayoutError::Truncated { needed: end })
    };

    let start = add(add(base, u32::from(header.header_size))?, header.image_size)?;
    let protected_end = add(start, u32::from(header.protected_tlv_size))?;

    let (mut magic, mut total) = info_at(start)?;
    let mut offset = start;
    if magic == PROTECTED_INFO_MAGIC {
        if total != header.protected_tlv_size {
            return Err(LayoutError::ProtectedSize {
                header: header.protected_tlv_size,
                area: total,
            });
        }
        offset = protected_end;
        (magic, total) = info_at(offset)?;
    } else if magic == INFO_MAGIC && header.protected_tlv_size != 0 {
        return Err(LayoutError::ProtectedSize {
            header: header.protected_tlv_size,
            area: 0,
        });
    }
    if magic != INFO_MAGIC {
        return Err(LayoutError::Missing { offset, magic });
    }
    let end = add(protected_end, u32::from(total))?;
    check_end(data, end, slot_size)?;
    Ok(Layout {
        start,
        protected_end,
        end,
        unprotected_total: total,
    })
}

fn check_end(data: &[u8], end: u32, slot_size: Option<u32>) -> Result<(), LayoutError> {
    if let Some(slot_size) = slot_size.filter(|&size| end > size) {
        return Err(LayoutError::ExceedsSlot { end, slot_size });
    }
    match usize::try_from(end) {
        Ok(end) if end <= data.len() => Ok(()),
        _ => Err(LayoutError::Truncated { needed: end }),
    }
}

/// Records of an image, in the order of the bootloader. See [`tlvs()`].
#[derive(Clone)]
pub struct Tlvs<'a> {
    data: &'a [u8],
    next: u32,
    protected_end: u32,
    end: u32,
    has_protected: bool,
    error: Option<u32>,
}

impl<'a> Tlvs<'a> {
    pub(crate) fn new(data: &'a [u8], layout: &Layout) -> Self {
        Self {
            data,
            next: layout.start.saturating_add(TLV_HEADER_LEN),
            protected_end: layout.protected_end,
            end: layout.end,
            has_protected: layout.protected_end > layout.start,
            error: None,
        }
    }

    /// Offset of the record that does not fit into the area, if the iterator stopped at one.
    /// MCUboot v2.5.0 refuses such an image. Only final once [`Iterator::next`] returned `None`.
    #[must_use]
    pub const fn error_offset(&self) -> Option<u32> {
        self.error
    }

    fn read(&self) -> Option<Tlv> {
        let room = self.end.checked_sub(self.next)?;
        let room = room.checked_sub(TLV_HEADER_LEN)?;
        let kind = TlvKind::from_raw(u16_at(self.data, self.next)?);
        let len = u16_at(self.data, self.next.checked_add(2)?)?;
        if u32::from(len) > room {
            return None;
        }
        let offset = self.next.checked_add(TLV_HEADER_LEN)?;
        let end = offset.checked_add(u32::from(len))?;
        let area = if offset < self.protected_end {
            TlvArea::Protected
        } else {
            TlvArea::Unprotected
        };
        Some(Tlv {
            kind,
            area,
            offset,
            len,
            crosses_areas: self.next < self.protected_end && end > self.protected_end,
            value: value_of(self.data, kind, offset, len),
        })
    }
}

impl Iterator for Tlvs<'_> {
    type Item = Tlv;

    fn next(&mut self) -> Option<Tlv> {
        if self.error.is_some() {
            return None;
        }
        // The second info header is skipped only if a record ends exactly in front of it.
        if self.has_protected && self.next == self.protected_end && self.next < self.end {
            self.next = self.next.saturating_add(TLV_HEADER_LEN);
        }
        if self.next >= self.end {
            return None;
        }
        let Some(tlv) = self.read() else {
            self.error = Some(self.next);
            return None;
        };
        // `read` checked that this sum does not exceed `end`.
        self.next = tlv.offset.saturating_add(u32::from(tlv.len));
        Some(tlv)
    }
}

impl core::iter::FusedIterator for Tlvs<'_> {}

impl fmt::Debug for Tlvs<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tlvs")
            .field("next", &self.next)
            .field("end", &self.end)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

fn value_of(data: &[u8], kind: TlvKind, offset: u32, len: u16) -> TlvValue {
    let value = match (kind, len) {
        (TlvKind::SecurityCounter, 4) => u32_at(data, offset).map(TlvValue::SecurityCounter),
        (TlvKind::DecompressedSize, 4) => u32_at(data, offset).map(TlvValue::DecompressedSize),
        (TlvKind::PureMarker, 1) => u8_at(data, offset).map(TlvValue::PureMarker),
        (TlvKind::Dependency, 12) => dependency(data, offset),
        _ => None,
    };
    value.unwrap_or(TlvValue::NotDecoded)
}

fn dependency(data: &[u8], offset: u32) -> Option<TlvValue> {
    Some(TlvValue::Dependency {
        image: u8_at(data, offset)?,
        version: Version::read(data, offset.checked_add(4)?)?,
    })
}

/// Lists the TLV records of an image, protected area first.
///
/// `None` if there is no image or no usable TLV area; [`crate::inspect()`] says why. The iterator
/// stops at the first record that does not fit, see [`Tlvs::error_offset`].
#[must_use]
pub fn tlvs<'a>(data: &'a [u8], context: &Context) -> Option<Tlvs<'a>> {
    let view = View::new(data, context);
    let raw = view.header_bytes(context.image_offset())?;
    if Content::of(raw, context.erased_value()) != Content::Image {
        return None;
    }
    let header = Header::parse(raw)?;
    let layout = locate(view.data, &header, context.image_offset(), view.slot_size).ok()?;
    Some(Tlvs::new(view.data, &layout))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::Flags;
    use std::vec::Vec;

    fn header(image_size: u32, protected_tlv_size: u16) -> Header {
        Header {
            load_address: 0,
            header_size: 32,
            protected_tlv_size,
            image_size,
            flags: Flags::from_raw(0),
            version: Version {
                major: 1,
                minor: 0,
                revision: 0,
                build: 0,
            },
            padding: 0,
        }
    }

    /// 32 bytes in place of the header, then the TLV bytes.
    fn image(tlv: &[u8]) -> Vec<u8> {
        let mut image = std::vec![0; 32];
        image.extend_from_slice(tlv);
        image
    }

    #[test]
    fn locates_both_areas() {
        let data = image(&[0x08, 0x69, 4, 0, 0x07, 0x69, 9, 0, 0xA0, 0, 1, 0, 0]);
        let layout = locate(&data, &header(0, 4), 0, None).unwrap();
        assert_eq!(
            layout,
            Layout {
                start: 32,
                protected_end: 36,
                end: 45,
                unprotected_total: 9,
            }
        );
        let records: Vec<Tlv> = Tlvs::new(&data, &layout).collect();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].offset, 44);
        assert_eq!(records[0].area, TlvArea::Unprotected);
    }

    #[test]
    fn sizes_that_overflow() {
        let data = image(&[]);
        for (image_size, protected) in [
            (u32::MAX, 0),
            (u32::MAX - 32, 1),
            (u32::MAX - 32, 0), // the info header itself overflows
        ] {
            assert_eq!(
                locate(&data, &header(image_size, protected), 0, None),
                Err(LayoutError::Overflow)
            );
        }
        assert_eq!(
            locate(&data, &header(0, 0), u32::MAX, None),
            Err(LayoutError::Overflow)
        );
    }

    #[test]
    fn slot_limit_comes_before_truncation() {
        let data = image(&[]);
        assert_eq!(
            locate(&data, &header(100, 0), 0, Some(135)),
            Err(LayoutError::ExceedsSlot {
                end: 136,
                slot_size: 135
            })
        );
        assert_eq!(
            locate(&data, &header(100, 0), 0, Some(136)),
            Err(LayoutError::Truncated { needed: 136 })
        );
    }

    #[test]
    fn total_smaller_than_the_info_header() {
        for total in 0..4 {
            let data = image(&[0x07, 0x69, total, 0]);
            let layout = locate(&data, &header(0, 0), 0, None).unwrap();
            let mut records = Tlvs::new(&data, &layout);
            assert_eq!(records.next(), None);
            assert_eq!(records.error_offset(), None);
            assert_eq!(layout.unprotected_total, u16::from(total));
        }
    }
}
