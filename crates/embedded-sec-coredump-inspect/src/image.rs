//! What kind of input was supplied and where its ELF part lies.

use crate::bytes::available;
use crate::chip::ChipId;
use crate::context::Context;
use crate::elf::{has_magic, CoreFile};
use crate::error::Error;
use crate::header::{Header, MIN_HEADER_LEN};

/// First word of an erased partition, and of one that `esp_core_dump_image_erase` cleared
/// (ESP-IDF v6.1.1 `src/core_dump_flash.c`, lines 19, 401-431 and 475).
const BLANK_WORD: [u8; 4] = [0xFF; 4];

/// Classified input.
pub(crate) enum Content {
    /// The place of the header is erased.
    Blank,
    /// An ELF file without the core dump container, for example saved by `esp-coredump`.
    BareElf,
    /// Anything else, read as a header.
    Container(Header),
}

/// The part of the input that belongs to the partition, and its classification.
///
/// No `Debug`: `bytes` is captured memory.
pub(crate) struct Image<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) content: Content,
}

impl<'a> Image<'a> {
    pub(crate) fn open(input: &'a [u8], context: &Context) -> Result<Self, Error> {
        let bytes = available(input, 0, context.partition_size().unwrap_or(u32::MAX));
        let content = if bytes.len() < MIN_HEADER_LEN {
            None
        } else if bytes.starts_with(&BLANK_WORD) {
            Some(Content::Blank)
        } else if has_magic(bytes) {
            // Read as a header, the magic would be a length above 1 GiB.
            Some(Content::BareElf)
        } else {
            Header::read(bytes).map(Content::Container)
        };
        content
            .map(|content| Self { bytes, content })
            .ok_or(Error::Truncated {
                needed: MIN_HEADER_LEN,
                actual: bytes.len(),
            })
    }

    pub(crate) fn header(&self) -> Option<Header> {
        match self.content {
            Content::Container(header) => Some(header),
            Content::Blank | Content::BareElf => None,
        }
    }

    pub(crate) fn chip(&self) -> Option<ChipId> {
        self.header().map(|header| header.chip)
    }

    /// The ELF core file, if the format has one and its header is usable.
    ///
    /// Works on damaged images too: with an impossible `data_len`, everything behind the
    /// header is used.
    pub(crate) fn core_file(&self) -> Option<CoreFile<'a>> {
        match self.content {
            Content::Blank => None,
            Content::BareElf => CoreFile::parse(self.bytes),
            Content::Container(header) => {
                if !header.version.is_elf() {
                    return None;
                }
                let start = header.version.header_len()?;
                let end = header.covered_len().unwrap_or(u32::MAX);
                CoreFile::parse(available(self.bytes, start, end.checked_sub(start)?))
            }
        }
    }
}
