//! The footer in the last 64 bytes of a partition.

use crate::bytes::{be32, be64, first_nonzero, len64};
use crate::error::Error;
use crate::image::MAX_VBMETA_LEN;

/// Length of the footer in bytes.
pub const FOOTER_LEN: usize = 64;

/// The same as a number of the format.
const FOOTER_LEN_64: u64 = 64;

/// Offset of the reserved bytes in the footer.
const RESERVED: usize = 36;

/// Contents of the footer. Nothing protects it: the signature does not cover it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Footer {
    original_image_size: u64,
    vbmeta_offset: u64,
    vbmeta_size: u64,
    reserved_nonzero: Option<usize>,
}

impl Footer {
    /// Size of the image before the metadata was added.
    #[must_use]
    pub const fn original_image_size(&self) -> u64 {
        self.original_image_size
    }

    /// Offset of the vbmeta structure in the partition.
    #[must_use]
    pub const fn vbmeta_offset(&self) -> u64 {
        self.vbmeta_offset
    }

    /// Size of the vbmeta structure.
    #[must_use]
    pub const fn vbmeta_size(&self) -> u64 {
        self.vbmeta_size
    }

    /// Offset in the footer of the first reserved byte that is not 0.
    pub(crate) const fn reserved_nonzero(&self) -> Option<usize> {
        self.reserved_nonzero
    }
}

/// Reads the footer of a partition that is too large to be passed to [`crate::parse_partition`].
///
/// `tail` ends where the partition ends; its last 64 bytes are read. `partition_len` is the size of
/// the partition in bytes. Read `vbmeta_size` bytes at `vbmeta_offset` next, pass them to
/// [`crate::parse_vbmeta`], and add the footer with [`crate::VbmetaImage::with_footer`].
///
/// # Errors
///
/// [`Error::NoFooter`] if there is none, other errors if it cannot be used.
pub fn parse_footer(tail: &[u8], partition_len: u64) -> Result<Footer, Error> {
    let too_short = Error::InputTooShort { needed: FOOTER_LEN_64, actual: len64(tail) };
    let start = tail.len().checked_sub(FOOTER_LEN).ok_or(too_short)?;
    let footer = tail.get(start..).ok_or(too_short)?;
    if !footer.starts_with(b"AVBf") {
        return Err(Error::NoFooter);
    }
    let major = be32(footer, 4).ok_or(too_short)?;
    if major > 1 {
        return Err(Error::FooterVersion { major });
    }
    let original_image_size = be64(footer, 12).ok_or(too_short)?;
    let vbmeta_offset = be64(footer, 20).ok_or(too_short)?;
    let vbmeta_size = be64(footer, 28).ok_or(too_short)?;
    if vbmeta_size > MAX_VBMETA_LEN {
        return Err(Error::FooterVbmetaTooLarge { size: vbmeta_size });
    }
    let limit = partition_len.checked_sub(FOOTER_LEN_64).ok_or(Error::FooterRange)?;
    match vbmeta_offset.checked_add(vbmeta_size) {
        Some(end) if end <= limit => {}
        _ => return Err(Error::FooterRange),
    }
    Ok(Footer {
        original_image_size,
        vbmeta_offset,
        vbmeta_size,
        reserved_nonzero: first_nonzero(footer, RESERVED, FOOTER_LEN),
    })
}
