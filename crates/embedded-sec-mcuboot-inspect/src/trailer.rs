//! Slot trailer: magic, flags and swap information.

use crate::bytes::{chunk_at, existing, saturating_u32, u32_at, u8_at};
use crate::context::{Context, MaxAlign, SlotRole, UpdateMode};

const MAGIC_LEN: u32 = 16;
/// Magic for an alignment of 8.
const MAGIC_A8: [u8; 16] = [
    0x77, 0xC2, 0x95, 0xF3, 0x60, 0xD2, 0xEF, 0x7F, 0x35, 0x52, 0x50, 0x0F, 0x2C, 0xB6, 0x79, 0x80,
];
/// Magic for other alignments, behind the alignment as `u16`.
const MAGIC_TAIL: [u8; 14] = [
    0x2D, 0xE1, 0x5D, 0x29, 0x41, 0x0B, 0x8D, 0x77, 0x67, 0x9C, 0x11, 0x0F, 0x1F, 0x8A,
];
/// Two keys of 32 bytes. Smaller keys lie in the upper part of this range.
const KEY_AREA_LEN: u32 = 64;
/// So many unexpected bytes in the key area are reported. Own choice: a random 16-byte key has
/// about 15.7 bytes that are neither erased nor a swap status.
const KEY_BYTES_THRESHOLD: usize = 8;

/// Why the trailer was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrailerNotChecked {
    /// The caller stated that the input is an image file without trailer.
    ImageOnly,
    /// Nothing shows whether the input is a whole slot.
    InputUnknown,
    /// The input is shorter than the stated slot.
    InputIncomplete,
    /// The slot is too small for a trailer.
    SlotTooSmall,
}

/// State of the trailer magic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrailerMagic {
    /// Correct for the alignment stated by the caller, or for its own if none was stated.
    Good,
    /// Erased: no update requested, nothing swapped.
    Erased,
    /// Correct for another alignment than the stated one. The bootloader sees it as bad.
    OtherAlign(MaxAlign),
    /// Something else.
    Bad,
}

/// State of a flag byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Flag {
    /// 1.
    Set,
    /// Erased.
    Unset,
    /// Any other value. It is not shown: with a wrong statement by the caller, it could be a byte
    /// of a key.
    Bad,
}

impl Flag {
    const fn decode(raw: u8, erased: u8) -> Self {
        if raw == erased {
            Self::Unset
        } else if raw == 1 {
            Self::Set
        } else {
            Self::Bad
        }
    }
}

/// Type of a swap that was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SwapType {
    /// None: 1, or erased.
    None,
    /// Test.
    Test,
    /// Permanent.
    Permanent,
    /// Revert.
    Revert,
    /// Other value, not shown for the reason given at [`Flag::Bad`]. MCUboot treats values above 4
    /// as none.
    Unknown,
}

/// Flags and values of the trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TrailerFields {
    /// The running application confirmed the image, or `imgtool --confirm` did.
    pub image_ok: Flag,
    /// The bootloader finished copying.
    pub copy_done: Flag,
    /// Type of a swap that was started.
    pub swap_type: SwapType,
    /// Image number of that swap. 0 without a good magic or a known type.
    pub swap_image: u8,
    /// Number of bytes to swap. `None` if erased, without a good magic, if the update mode is not
    /// stated or has no such field, or if the value does not look like a size: larger than the
    /// slot, or followed by data where the field is padded. The place can then hold a key.
    pub swap_size: Option<u32>,
}

/// Slot trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Trailer {
    /// Magic.
    pub magic: TrailerMagic,
    /// Alignment used to locate the fields: the one from the magic, else the stated one.
    pub max_align: Option<MaxAlign>,
    /// Fields. `None` without a known alignment.
    pub fields: Option<TrailerFields>,
}

/// The trailer, or why there is none in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrailerStatus {
    /// Not read.
    NotChecked(TrailerNotChecked),
    /// Read.
    Present(Trailer),
}

/// What this slot asks the bootloader to do at the next boot.
///
/// MCUboot decides from both slots, and a request in the secondary slot has priority. The value
/// covers this slot only and assumes that the image is accepted. An interrupted swap comes first,
/// see [`crate::Finding::SwapInterrupted`]. With swap using scratch, the scratch area can hold the
/// only trace of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NextBoot {
    /// Cannot be told: trailer not read, slot role or update mode missing, a bad magic that another
    /// build could accept, or a request for something that is not a readable image.
    Undetermined,
    /// This slot asks for nothing.
    NoChange,
    /// The image is started once and reverted unless it is confirmed.
    Test,
    /// The image replaces the current one for good.
    Permanent,
    /// The previous image comes back into the primary slot. With swap using offset, the secondary
    /// slot can say so, and it is the image there that comes back. With direct-xip or RAM load, if
    /// built with revert support, the slot is erased.
    Revert,
}

/// Offsets of the trailer fields in the slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Offsets {
    image_ok: u32,
    copy_done: u32,
    swap_info: u32,
    swap_size: Option<u32>,
    /// Range that holds the encryption keys of a swap, if the mode has them.
    keys: Option<(u32, u32)>,
    /// Start of the part of the trailer whose position is known.
    pub(crate) lower: u32,
}

impl Offsets {
    /// `None` if the slot is too small.
    pub(crate) fn new(slot_size: u32, align: MaxAlign, mode: UpdateMode) -> Option<Self> {
        let align = align.bytes();
        let below_magic = slot_size.checked_sub(MAGIC_LEN)?.checked_sub(align)?;
        let image_ok = below_magic - below_magic % align;
        let copy_done = image_ok.checked_sub(align)?;
        let swap_info = copy_done.checked_sub(align)?;
        let base = Self {
            image_ok,
            copy_done,
            swap_info,
            swap_size: None,
            keys: None,
            lower: swap_info,
        };
        let first = swap_info.checked_sub(align)?;
        let second = first.checked_sub(align)?;
        Some(match mode {
            UpdateMode::OverwriteOnly | UpdateMode::DirectXip | UpdateMode::RamLoad => base,
            UpdateMode::SwapScratch | UpdateMode::SwapMove => Self {
                swap_size: Some(first),
                keys: Some((first.saturating_sub(KEY_AREA_LEN), first)),
                lower: first,
                ..base
            },
            UpdateMode::SwapOffset => Self {
                swap_size: Some(second),
                keys: Some((second.saturating_sub(KEY_AREA_LEN), second)),
                lower: second,
                ..base
            },
            // Covers both layouts. The swap size of the second is too short to pass for a key.
            UpdateMode::Unknown => Self {
                keys: Some((second.saturating_sub(KEY_AREA_LEN), first)),
                lower: first,
                ..base
            },
        })
    }

    /// The key range, if it holds data that is neither erased nor a swap status.
    pub(crate) fn possible_keys(&self, slot: &[u8], erased: u8) -> Option<(u32, u32)> {
        let (from, to) = self.keys?;
        let unexpected = existing(slot, from, to)
            .iter()
            .filter(|&&byte| byte != erased && !matches!(byte, 0xFF | 1..=3))
            .count();
        (unexpected >= KEY_BYTES_THRESHOLD).then_some((from, to))
    }
}

enum RawMagic {
    Erased,
    Valid(MaxAlign),
    Bad,
}

fn decode_magic(raw: &[u8; 16], erased: u8) -> RawMagic {
    if raw.iter().all(|&byte| byte == erased) {
        return RawMagic::Erased;
    }
    if *raw == MAGIC_A8 {
        return RawMagic::Valid(MaxAlign::A8);
    }
    let (align, tail) = raw.split_at(2);
    match align {
        [16, 0] if *tail == MAGIC_TAIL => RawMagic::Valid(MaxAlign::A16),
        [32, 0] if *tail == MAGIC_TAIL => RawMagic::Valid(MaxAlign::A32),
        _ => RawMagic::Bad,
    }
}

/// `true` if the last 16 bytes are a trailer magic of a known alignment.
pub(crate) fn ends_with_magic(data: &[u8]) -> bool {
    data.last_chunk::<16>().is_some_and(|raw| {
        *raw == MAGIC_A8 || (matches!(raw, [16 | 32, 0, ..]) && raw.ends_with(&MAGIC_TAIL))
    })
}

/// Reads the trailer of a whole slot.
pub(crate) fn read(slot: &[u8], context: &Context) -> TrailerStatus {
    let too_small = TrailerStatus::NotChecked(TrailerNotChecked::SlotTooSmall);
    let slot_size = saturating_u32(slot.len());
    let Some(raw) = slot_size
        .checked_sub(MAGIC_LEN)
        .and_then(|offset| chunk_at::<16>(slot, offset))
    else {
        return too_small;
    };
    let stated = context.max_align();
    let (magic, own) = match decode_magic(raw, context.erased_value()) {
        RawMagic::Erased => (TrailerMagic::Erased, None),
        RawMagic::Bad => (TrailerMagic::Bad, None),
        RawMagic::Valid(own) if stated.unwrap_or(own) == own => (TrailerMagic::Good, Some(own)),
        RawMagic::Valid(own) => (TrailerMagic::OtherAlign(own), Some(own)),
    };
    // Whoever wrote a valid magic wrote the fields for the same alignment.
    let Some(align) = own.or(stated) else {
        return TrailerStatus::Present(Trailer {
            magic,
            max_align: None,
            fields: None,
        });
    };
    let fields = Offsets::new(slot_size, align, context.update_mode()).and_then(|offsets| {
        let reader = FieldReader {
            slot,
            align: align.bytes(),
            erased: context.erased_value(),
            magic_is_good: magic == TrailerMagic::Good,
        };
        reader.fields(&offsets)
    });
    if fields.is_none() {
        return too_small;
    }
    TrailerStatus::Present(Trailer {
        magic,
        max_align: Some(align),
        fields,
    })
}

/// Reads the fields without letting key bytes out.
///
/// MCUboot writes the keys before the magic. Without a good magic, the position of the fields rests
/// on the word of the caller, and a wrong one can point into the keys.
struct FieldReader<'a> {
    slot: &'a [u8],
    align: u32,
    erased: u8,
    magic_is_good: bool,
}

impl FieldReader<'_> {
    fn fields(&self, offsets: &Offsets) -> Option<TrailerFields> {
        let (swap_type, swap_image) = self.swap_info(offsets.swap_info)?;
        Some(TrailerFields {
            image_ok: self.flag(offsets.image_ok)?,
            copy_done: self.flag(offsets.copy_done)?,
            swap_type,
            swap_image,
            swap_size: offsets.swap_size.and_then(|offset| self.swap_size(offset)),
        })
    }

    /// `true` if the field of `len` bytes is followed by erased bytes up to the next field, as
    /// MCUboot and `imgtool` write it.
    fn is_padded(&self, offset: u32, len: u32) -> bool {
        let from = offset.saturating_add(len);
        let to = offset.saturating_add(self.align);
        existing(self.slot, from, to)
            .iter()
            .all(|&byte| byte == self.erased)
    }

    fn flag(&self, offset: u32) -> Option<Flag> {
        let raw = u8_at(self.slot, offset)?;
        Some(if self.magic_is_good || self.is_padded(offset, 1) {
            Flag::decode(raw, self.erased)
        } else {
            Flag::Bad
        })
    }

    fn swap_info(&self, offset: u32) -> Option<(SwapType, u8)> {
        let raw = u8_at(self.slot, offset)?;
        if !self.magic_is_good && !self.is_padded(offset, 1) {
            return Some((SwapType::Unknown, 0));
        }
        if raw == self.erased {
            return Some((SwapType::None, 0));
        }
        let swap_type = match raw & 0x0F {
            1 => SwapType::None,
            2 => SwapType::Test,
            3 => SwapType::Permanent,
            4 => SwapType::Revert,
            _ => return Some((SwapType::Unknown, 0)),
        };
        let image = if self.magic_is_good { raw >> 4 } else { 0 };
        Some((swap_type, image))
    }

    fn swap_size(&self, offset: u32) -> Option<u32> {
        let size = u32_at(self.slot, offset)?;
        let plausible = self.magic_is_good
            && size != u32::from_le_bytes([self.erased; 4])
            && size <= saturating_u32(self.slot.len())
            && self.is_padded(offset, 4);
        plausible.then_some(size)
    }
}

impl TrailerStatus {
    /// What the trailer asks for. Does not know whether there is an image.
    pub(crate) fn next_boot(&self, context: &Context) -> NextBoot {
        let Self::Present(trailer) = self else {
            return NextBoot::Undetermined;
        };
        let mode = context.update_mode();
        let either_slot = matches!(mode, UpdateMode::DirectXip | UpdateMode::RamLoad);
        if trailer.magic != TrailerMagic::Good {
            let ignored = match mode {
                UpdateMode::SwapScratch | UpdateMode::SwapMove | UpdateMode::SwapOffset => true,
                // Builds without swap can use an alignment, and so a magic, unknown to this crate.
                UpdateMode::OverwriteOnly | UpdateMode::Unknown => {
                    trailer.magic != TrailerMagic::Bad
                }
                // With revert support, these modes erase a slot without a good magic.
                UpdateMode::DirectXip | UpdateMode::RamLoad => false,
            };
            return if ignored {
                NextBoot::NoChange
            } else {
                NextBoot::Undetermined
            };
        }
        let Some(fields) = trailer.fields else {
            return NextBoot::Undetermined;
        };
        let copied = fields.copy_done == Flag::Set;
        if either_slot {
            return if copied && fields.image_ok != Flag::Set {
                NextBoot::Revert
            } else {
                NextBoot::NoChange
            };
        }
        match (context.slot_role(), fields.image_ok) {
            (SlotRole::Unknown, _) => NextBoot::Undetermined,
            // What an overwrite-only bootloader leaves in the primary trailer was not examined.
            (SlotRole::Primary, _) if mode == UpdateMode::OverwriteOnly => NextBoot::Undetermined,
            (SlotRole::Primary, Flag::Unset) if copied => NextBoot::Revert,
            (SlotRole::Primary, _) => NextBoot::NoChange,
            (SlotRole::Secondary, Flag::Bad) => NextBoot::NoChange,
            (SlotRole::Secondary, Flag::Set) => NextBoot::Permanent,
            // There is no way back in this mode, so a test is permanent.
            (SlotRole::Secondary, Flag::Unset) if mode == UpdateMode::OverwriteOnly => {
                NextBoot::Permanent
            }
            (SlotRole::Secondary, Flag::Unset) if copied && mode == UpdateMode::SwapOffset => {
                NextBoot::Revert
            }
            (SlotRole::Secondary, Flag::Unset) if copied && mode == UpdateMode::Unknown => {
                NextBoot::Undetermined
            }
            (SlotRole::Secondary, Flag::Unset) => NextBoot::Test,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_for_each_alignment() {
        // Slot of 0x1000 bytes, magic at 0xFF0.
        // A8:  0xFF0 - 8 = 0xFE8, then steps of 8.
        // A16: 0xFF0 - 16 = 0xFE0, then steps of 16.
        // A32: 0xFF0 - 32 = 0xFD0, rounded down to 0xFC0, then steps of 32.
        for (align, image_ok, copy_done, swap_info, swap_size) in [
            (MaxAlign::A8, 0xFE8, 0xFE0, 0xFD8, 0xFD0),
            (MaxAlign::A16, 0xFE0, 0xFD0, 0xFC0, 0xFB0),
            (MaxAlign::A32, 0xFC0, 0xFA0, 0xF80, 0xF60),
        ] {
            let offsets = Offsets::new(0x1000, align, UpdateMode::SwapScratch).unwrap();
            assert_eq!(offsets.image_ok, image_ok);
            assert_eq!(offsets.copy_done, copy_done);
            assert_eq!(offsets.swap_info, swap_info);
            assert_eq!(offsets.swap_size, Some(swap_size));
            assert_eq!(offsets.lower, swap_size);
            assert_eq!(offsets.keys, Some((swap_size - 64, swap_size)));
        }
    }

    #[test]
    fn offsets_for_other_modes() {
        let offsets = |mode| Offsets::new(0x1000, MaxAlign::A8, mode).unwrap();
        // The unprotected TLV sizes are at 0xFD0, the swap size one step lower.
        assert_eq!(offsets(UpdateMode::SwapOffset).swap_size, Some(0xFC8));
        assert_eq!(offsets(UpdateMode::SwapOffset).lower, 0xFC8);
        assert_eq!(offsets(UpdateMode::Unknown).swap_size, None);
        assert_eq!(offsets(UpdateMode::Unknown).lower, 0xFD0);
        assert_eq!(offsets(UpdateMode::Unknown).keys, Some((0xF88, 0xFD0)));
        assert_eq!(offsets(UpdateMode::DirectXip).lower, 0xFD8);
        assert_eq!(offsets(UpdateMode::DirectXip).keys, None);
    }

    #[test]
    fn small_slots() {
        // 16 (magic) + 5 x 8 = 56 bytes is the minimum for A8.
        assert!(Offsets::new(56, MaxAlign::A8, UpdateMode::Unknown).is_some());
        assert!(Offsets::new(55, MaxAlign::A8, UpdateMode::Unknown).is_none());
        for size in 0..256 {
            for align in [MaxAlign::A8, MaxAlign::A16, MaxAlign::A32] {
                let _ = Offsets::new(size, align, UpdateMode::SwapOffset);
            }
        }
    }

    #[test]
    fn magic_values() {
        let mut raw = [0u8; 16];
        raw[2..].copy_from_slice(&MAGIC_TAIL);
        for (align, expected) in [(16, Some(MaxAlign::A16)), (32, Some(MaxAlign::A32)), (8, None)] {
            raw[0] = align;
            let found = match decode_magic(&raw, 0xFF) {
                RawMagic::Valid(found) => Some(found),
                _ => None,
            };
            assert_eq!(found, expected);
            assert_eq!(ends_with_magic(&raw), expected.is_some());
        }
        assert!(ends_with_magic(&MAGIC_A8));
        assert!(!ends_with_magic(&MAGIC_A8[1..]));
        assert!(matches!(decode_magic(&[0xFF; 16], 0xFF), RawMagic::Erased));
        assert!(matches!(decode_magic(&[0xFF; 16], 0x00), RawMagic::Bad));
    }

    #[test]
    fn flag_values() {
        assert_eq!(Flag::decode(0xFF, 0xFF), Flag::Unset);
        assert_eq!(Flag::decode(0x01, 0xFF), Flag::Set);
        assert_eq!(Flag::decode(0x00, 0xFF), Flag::Bad);
        assert_eq!(Flag::decode(0x00, 0x00), Flag::Unset);
        assert_eq!(Flag::decode(0xFF, 0x00), Flag::Bad);
    }

    #[test]
    fn fields_without_padding() {
        // One field of 8 bytes with something behind its value.
        let slot = [0x12, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x55];
        let reader = |magic_is_good| FieldReader {
            slot: &slot,
            align: 8,
            erased: 0xFF,
            magic_is_good,
        };
        // A good magic vouches for the position, as for MCUboot.
        assert_eq!(reader(true).swap_info(0), Some((SwapType::Test, 1)));
        assert_eq!(reader(false).swap_info(0), Some((SwapType::Unknown, 0)));
        assert_eq!(reader(false).flag(4), Some(Flag::Bad));
        assert_eq!(reader(true).flag(4), Some(Flag::Unset));
        assert_eq!(reader(true).swap_size(0), None);
        assert_eq!(reader(true).flag(8), None);
    }
}
