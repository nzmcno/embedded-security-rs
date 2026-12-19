//! Whole-image parsing: segments, checksum, appended hash and application descriptor.

use core::fmt;

use crate::app_desc::{AppDescError, AppDescriptor};
use crate::header::{ImageHeader, HEADER_LEN, MAX_SEGMENTS};
use crate::region::NON_LOADED_ADDR_LIMIT;
use crate::Error;

/// Size of a segment header (load address + data length).
pub const SEGMENT_HEADER_LEN: usize = 8;
/// Seed of the one-byte image checksum (`ESP_ROM_CHECKSUM_INITIAL`).
pub const CHECKSUM_SEED: u8 = 0xEF;
/// Length of the appended SHA-256 simple hash.
pub const APPENDED_HASH_LEN: usize = 32;
/// Alignment of the block that ends with the checksum byte.
const CHECKSUM_BLOCK_ALIGN: usize = 16;

/// One segment as declared by its header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SegmentInfo {
    /// Zero-based position in the segment table.
    pub index: u8,
    /// Address the segment is loaded or mapped to.
    pub load_addr: u32,
    /// Length of the segment data in bytes.
    pub data_len: u32,
    /// Offset of the segment data from the start of the image.
    pub data_offset: u32,
}

impl SegmentInfo {
    const EMPTY: Self = Self {
        index: 0,
        load_addr: 0,
        data_len: 0,
        data_offset: 0,
    };

    /// `true` unless the load address is in ESP-IDF's "not loaded" range
    /// (below [`NON_LOADED_ADDR_LIMIT`], e.g. padding segments at address 0).
    #[must_use]
    pub const fn is_loaded(&self) -> bool {
        self.load_addr >= NON_LOADED_ADDR_LIMIT
    }

    /// One past the last load address, computed in `u64` (cannot overflow).
    #[must_use]
    pub fn load_end(&self) -> u64 {
        u64::from(self.load_addr) + u64::from(self.data_len)
    }

    /// `true` when both segments are loaded, non-empty and their load ranges intersect.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.is_loaded()
            && other.is_loaded()
            && self.data_len != 0
            && other.data_len != 0
            && u64::from(self.load_addr) < other.load_end()
            && u64::from(other.load_addr) < self.load_end()
    }
}

/// Stored versus recomputed checksum byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChecksumCheck {
    /// Byte found in the image.
    pub stored: u8,
    /// `0xEF` XOR every segment data byte.
    pub computed: u8,
}

impl ChecksumCheck {
    /// `true` when stored and computed values agree.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.stored == self.computed
    }
}

/// Outcome of comparing the appended SHA-256 simple hash.
///
/// The simple hash detects corruption only; anyone can recompute it. It is not a
/// signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashStatus {
    /// The header does not announce an appended hash.
    NotAppended,
    /// A hash is appended but was not compared.
    NotChecked,
    /// The appended hash equals the hash of the covered bytes.
    Match,
    /// The appended hash differs from the hash of the covered bytes.
    Mismatch,
}

/// Parsed view of an application image. Borrows the input.
#[derive(Clone)]
pub struct ImageInfo<'a> {
    bytes: &'a [u8],
    header: ImageHeader,
    segments: [SegmentInfo; MAX_SEGMENTS],
    segment_count: usize,
    checksum: ChecksumCheck,
    hashed_len: usize,
    appended_hash: Option<[u8; APPENDED_HASH_LEN]>,
    image_len: usize,
    app_desc: Result<AppDescriptor<'a>, AppDescError>,
}

/// Parses an ESP application image from `bytes`.
///
/// Reads the header, walks at most 16 segment headers, folds the checksum over the
/// segment data, locates the checksum byte at the end of the next 16-byte aligned block,
/// reads the appended SHA-256 when announced, and decodes the application descriptor at
/// the start of the first segment. Bytes after the image (signature blocks, padding) are
/// allowed and reported by [`ImageInfo::trailing_len`].
///
/// # Errors
///
/// Any [`Error`] variant describing the first structural problem found.
pub fn parse_image(bytes: &[u8]) -> Result<ImageInfo<'_>, Error> {
    let header = ImageHeader::parse(bytes)?;
    let segment_count = usize::from(header.segment_count);
    let mut segments = [SegmentInfo::EMPTY; MAX_SEGMENTS];
    let mut offset = HEADER_LEN;
    let mut computed = CHECKSUM_SEED;

    for (i, slot) in segments.iter_mut().enumerate().take(segment_count) {
        let index = u8::try_from(i).map_err(|_| Error::LengthOverflow)?;
        let Some(sh) = bytes
            .get(offset..)
            .and_then(|rest| rest.first_chunk::<SEGMENT_HEADER_LEN>())
        else {
            return Err(Error::TruncatedSegmentHeader { index });
        };
        let load_addr = u32::from_le_bytes([sh[0], sh[1], sh[2], sh[3]]);
        let data_len = u32::from_le_bytes([sh[4], sh[5], sh[6], sh[7]]);
        let data_start = offset
            .checked_add(SEGMENT_HEADER_LEN)
            .ok_or(Error::LengthOverflow)?;
        let len = usize::try_from(data_len).map_err(|_| Error::LengthOverflow)?;
        let data_end = data_start.checked_add(len).ok_or(Error::LengthOverflow)?;
        let Some(data) = bytes.get(data_start..data_end) else {
            return Err(Error::TruncatedSegmentData { index });
        };
        computed = data.iter().fold(computed, |acc, b| acc ^ b);
        *slot = SegmentInfo {
            index,
            load_addr,
            data_len,
            data_offset: u32::try_from(data_start).map_err(|_| Error::LengthOverflow)?,
        };
        offset = data_end;
    }

    // The checksum byte is the last byte of the smallest 16-byte aligned block that has
    // room for it after the segment data.
    let hashed_len = offset
        .checked_add(CHECKSUM_BLOCK_ALIGN)
        .ok_or(Error::LengthOverflow)?
        & !(CHECKSUM_BLOCK_ALIGN - 1);
    let checksum_at = hashed_len.checked_sub(1).ok_or(Error::LengthOverflow)?;
    let stored = *bytes.get(checksum_at).ok_or(Error::TruncatedChecksum)?;

    let (appended_hash, image_len) = if header.has_appended_hash() {
        let end = hashed_len
            .checked_add(APPENDED_HASH_LEN)
            .ok_or(Error::LengthOverflow)?;
        let hash = bytes
            .get(hashed_len..end)
            .and_then(|s| <[u8; APPENDED_HASH_LEN]>::try_from(s).ok())
            .ok_or(Error::TruncatedAppendedHash)?;
        (Some(hash), end)
    } else {
        (None, hashed_len)
    };

    let app_desc = if segment_count == 0 {
        Err(AppDescError::NotPresent)
    } else {
        let first = segments[0];
        segment_bytes(bytes, &first).map_or(Err(AppDescError::NotPresent), AppDescriptor::parse)
    };

    Ok(ImageInfo {
        bytes,
        header,
        segments,
        segment_count,
        checksum: ChecksumCheck { stored, computed },
        hashed_len,
        appended_hash,
        image_len,
        app_desc,
    })
}

fn segment_bytes<'a>(bytes: &'a [u8], seg: &SegmentInfo) -> Option<&'a [u8]> {
    let start = usize::try_from(seg.data_offset).ok()?;
    let len = usize::try_from(seg.data_len).ok()?;
    bytes.get(start..start.checked_add(len)?)
}

impl<'a> ImageInfo<'a> {
    /// Decoded header.
    #[must_use]
    pub const fn header(&self) -> &ImageHeader {
        &self.header
    }

    /// Declared segments, in image order (`len() == header().segment_count`).
    #[must_use]
    pub fn segments(&self) -> &[SegmentInfo] {
        self.segments.get(..self.segment_count).unwrap_or(&[])
    }

    /// The data bytes of `segment` (borrowed from the input).
    #[must_use]
    pub fn segment_data(&self, segment: &SegmentInfo) -> Option<&'a [u8]> {
        segment_bytes(self.bytes, segment)
    }

    /// Stored and recomputed checksum.
    #[must_use]
    pub const fn checksum(&self) -> ChecksumCheck {
        self.checksum
    }

    /// The application descriptor, if present and complete.
    ///
    /// # Errors
    ///
    /// The [`AppDescError`] recorded during parsing.
    pub fn app_descriptor(&self) -> Result<&AppDescriptor<'a>, AppDescError> {
        self.app_desc.as_ref().map_err(|e| *e)
    }

    /// The appended SHA-256 simple hash, when announced by the header.
    #[must_use]
    pub const fn appended_hash(&self) -> Option<&[u8; APPENDED_HASH_LEN]> {
        self.appended_hash.as_ref()
    }

    /// Bytes covered by the appended hash: image start up to the end of the checksum
    /// block. Feed these to a (hardware) SHA-256 engine and pass the result to
    /// [`ImageInfo::check_appended_hash_with`].
    #[must_use]
    pub fn hashed_region(&self) -> &'a [u8] {
        self.bytes.get(..self.hashed_len).unwrap_or(&[])
    }

    /// Total image length: header, segments, padding, checksum and appended hash.
    #[must_use]
    pub const fn image_len(&self) -> usize {
        self.image_len
    }

    /// Bytes after the image in the supplied input (signature block, flash padding, ...).
    #[must_use]
    pub const fn trailing_len(&self) -> usize {
        self.bytes.len().saturating_sub(self.image_len)
    }

    /// [`HashStatus::NotAppended`] or [`HashStatus::NotChecked`], without hashing.
    #[must_use]
    pub const fn unchecked_hash_status(&self) -> HashStatus {
        if self.appended_hash.is_some() {
            HashStatus::NotChecked
        } else {
            HashStatus::NotAppended
        }
    }

    /// Compares the appended hash with a SHA-256 the caller computed over
    /// [`ImageInfo::hashed_region`] (for example with a hardware SHA peripheral).
    #[must_use]
    pub fn check_appended_hash_with(&self, computed: &[u8; APPENDED_HASH_LEN]) -> HashStatus {
        match &self.appended_hash {
            None => HashStatus::NotAppended,
            Some(stored) if stored == computed => HashStatus::Match,
            Some(_) => HashStatus::Mismatch,
        }
    }

    /// Computes SHA-256 over [`ImageInfo::hashed_region`] with RustCrypto `sha2` and
    /// compares it with the appended hash.
    #[cfg(feature = "sha2")]
    #[must_use]
    pub fn verify_appended_hash(&self) -> HashStatus {
        use sha2::{Digest, Sha256};
        if self.appended_hash.is_none() {
            return HashStatus::NotAppended;
        }
        let digest = Sha256::digest(self.hashed_region());
        let mut computed = [0u8; APPENDED_HASH_LEN];
        computed.copy_from_slice(digest.as_slice());
        self.check_appended_hash_with(&computed)
    }
}

impl fmt::Debug for ImageInfo<'_> {
    // Deliberately omits the image bytes.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImageInfo")
            .field("input_len", &self.bytes.len())
            .field("header", &self.header)
            .field("segments", &self.segments())
            .field("checksum", &self.checksum)
            .field("image_len", &self.image_len)
            .field("has_appended_hash", &self.appended_hash.is_some())
            .field("app_desc", &self.app_desc)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hand-derived minimal image: one segment loading `01 02 03 04` to 0x3FC8_8000.
    /// Checksum = 0xEF ^ 0x01 ^ 0x02 ^ 0x03 ^ 0x04 = 0xEF ^ 0x04 = 0xEB.
    /// Segment data ends at 36, so the checksum sits at 47 (block 32..48).
    fn minimal() -> [u8; 48] {
        let mut b = [0u8; 48];
        b[0] = 0xE9;
        b[1] = 1;
        b[12] = 0x09; // ESP32-S3
        b[24..28].copy_from_slice(&0x3FC8_8000u32.to_le_bytes());
        b[28..32].copy_from_slice(&4u32.to_le_bytes());
        b[32..36].copy_from_slice(&[1, 2, 3, 4]);
        b[47] = 0xEB;
        b
    }

    #[test]
    fn minimal_image_known_answer() {
        let bytes = minimal();
        let img = parse_image(&bytes).unwrap();
        assert_eq!(img.segments().len(), 1);
        let s = img.segments()[0];
        assert_eq!((s.load_addr, s.data_len, s.data_offset), (0x3FC8_8000, 4, 32));
        assert_eq!(img.segment_data(&s), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(img.checksum(), ChecksumCheck { stored: 0xEB, computed: 0xEB });
        assert!(img.checksum().is_valid());
        assert_eq!(img.image_len(), 48);
        assert_eq!(img.hashed_region().len(), 48);
        assert_eq!(img.trailing_len(), 0);
        assert_eq!(img.unchecked_hash_status(), HashStatus::NotAppended);
        assert_eq!(img.app_descriptor().err(), Some(AppDescError::NotPresent));
    }

    #[test]
    fn checksum_block_boundary() {
        // Segment data ending at offset 47 leaves exactly one byte: checksum at 47.
        let mut b = [0u8; 48];
        b[0] = 0xE9;
        b[1] = 1;
        b[28..32].copy_from_slice(&15u32.to_le_bytes());
        b[47] = CHECKSUM_SEED;
        let img = parse_image(&b).unwrap();
        assert_eq!(img.image_len(), 48);
        assert!(img.checksum().is_valid());
        // Data ending at 48 pushes the checksum to 63.
        let mut c = [0u8; 64];
        c[0] = 0xE9;
        c[1] = 1;
        c[28..32].copy_from_slice(&16u32.to_le_bytes());
        c[63] = CHECKSUM_SEED;
        assert_eq!(parse_image(&c).unwrap().image_len(), 64);
        assert_eq!(parse_image(&c[..63]).err(), Some(Error::TruncatedChecksum));
    }

    #[test]
    fn zero_segments() {
        let mut b = [0u8; 32];
        b[0] = 0xE9;
        b[31] = CHECKSUM_SEED;
        let img = parse_image(&b).unwrap();
        assert!(img.segments().is_empty());
        assert_eq!(img.image_len(), 32);
        assert!(img.checksum().is_valid());
    }

    #[test]
    fn huge_segment_length_is_truncation_not_panic() {
        let mut b = minimal();
        b[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        // 64-bit hosts: out of range; 32-bit hosts: the end offset overflows usize.
        assert!(matches!(
            parse_image(&b).err(),
            Some(Error::TruncatedSegmentData { index: 0 } | Error::LengthOverflow)
        ));
    }

    #[test]
    fn overlap_rules() {
        let a = SegmentInfo { index: 0, load_addr: 0x4037_0000, data_len: 0x100, data_offset: 32 };
        let mut b = a;
        b.index = 1;
        b.load_addr = 0x4037_00FF;
        assert!(a.overlaps(&b));
        b.load_addr = 0x4037_0100;
        assert!(!a.overlaps(&b));
        b.load_addr = 0;
        assert!(!a.overlaps(&b));
        let mut z = a;
        z.data_len = 0;
        assert!(!a.overlaps(&z));
    }
}
