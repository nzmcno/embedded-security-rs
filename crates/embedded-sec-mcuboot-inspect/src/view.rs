//! The part of the input that is analysed, and whether its end is the end of a slot.

use crate::bytes::saturating_u32;
use crate::context::{Context, InputKind};
use crate::header::HEADER_LEN;
use crate::trailer::{ends_with_magic, TrailerNotChecked};

#[derive(Clone, Copy)]
pub(crate) struct View<'a> {
    /// Input without bytes behind the stated slot.
    pub(crate) data: &'a [u8],
    /// Size of the slot, stated or taken from a whole slot.
    pub(crate) slot_size: Option<u32>,
    /// `None` if `data` is a whole slot, otherwise why the trailer cannot be read.
    pub(crate) no_trailer: Option<TrailerNotChecked>,
    /// Bytes behind the stated slot.
    pub(crate) ignored: u32,
}

impl<'a> View<'a> {
    pub(crate) fn new(input: &'a [u8], context: &Context) -> Self {
        let stated = context.slot_size();
        // Offsets are u32, so nothing behind 4 GiB is analysed.
        let limit = usize::try_from(stated.unwrap_or(u32::MAX)).unwrap_or(usize::MAX);
        let data = input.get(..limit).unwrap_or(input);
        let len = saturating_u32(data.len());
        let reaches_end = stated == Some(len);

        let no_trailer = match (context.input(), stated) {
            (InputKind::Image, _) => Some(TrailerNotChecked::ImageOnly),
            (InputKind::Slot, None) => None,
            (InputKind::Slot, Some(_)) if reaches_end => None,
            (InputKind::Slot, Some(_)) => Some(TrailerNotChecked::InputIncomplete),
            (InputKind::Unknown, Some(_)) if reaches_end => None,
            (InputKind::Unknown, None) if ends_with_magic(data) => None,
            (InputKind::Unknown, _) => Some(TrailerNotChecked::InputUnknown),
        };
        Self {
            data,
            slot_size: if no_trailer.is_none() {
                Some(len)
            } else {
                stated
            },
            no_trailer,
            ignored: saturating_u32(input.len().saturating_sub(data.len())),
        }
    }

    /// The header bytes at `offset`.
    pub(crate) fn header_bytes(&self, offset: u32) -> Option<&'a [u8; HEADER_LEN]> {
        crate::bytes::chunk_at(self.data, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: [u8; 64] = [0; 64];

    #[test]
    fn whole_slot_by_statement_or_size() {
        let slot = Context::new().with_input(InputKind::Slot);
        let view = View::new(&DATA, &slot);
        assert_eq!(view.no_trailer, None);
        assert_eq!(view.slot_size, Some(64));

        let view = View::new(&DATA, &Context::new().with_slot_size(64));
        assert_eq!(view.no_trailer, None);
    }

    #[test]
    fn size_and_input_disagree() {
        let slot = Context::new().with_input(InputKind::Slot);
        let view = View::new(&DATA, &slot.with_slot_size(65));
        assert_eq!(view.no_trailer, Some(TrailerNotChecked::InputIncomplete));
        assert_eq!(view.slot_size, Some(65));

        let view = View::new(&DATA, &slot.with_slot_size(60));
        assert_eq!(view.no_trailer, None);
        assert_eq!(view.data.len(), 60);
        assert_eq!(view.ignored, 4);
    }

    #[test]
    fn nothing_stated_and_no_magic() {
        let view = View::new(&DATA, &Context::new());
        assert_eq!(view.no_trailer, Some(TrailerNotChecked::InputUnknown));
        assert_eq!(view.slot_size, None);
        assert_eq!(view.ignored, 0);
    }
}
