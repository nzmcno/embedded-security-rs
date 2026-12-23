//! Image header.

use core::fmt;

use crate::bytes::{u16_at, u32_at, u8_at};

/// Size of the header structure. The header size stated in an image may be larger, never smaller.
pub const HEADER_LEN: usize = 32;

const MAGIC: u32 = 0x96F3_B83D;
const MAGIC_V1: u32 = 0x96F3_B83C;

/// What was found where the image header belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Content {
    /// An image with the current magic.
    Image,
    /// The header bytes are erased. The rest of the slot may still hold data.
    Erased,
    /// Magic from before MCUboot 1.0. Not analysed; current releases do not accept it.
    LegacyV1,
    /// Header for a big-endian target (`imgtool -e big`). Not analysed.
    BigEndian,
    /// Something else: other data, a wrong offset, or encrypted flash.
    Unknown,
}

impl Content {
    pub(crate) fn of(raw: &[u8; HEADER_LEN], erased: u8) -> Self {
        if raw.iter().all(|&byte| byte == erased) {
            return Self::Erased;
        }
        match magic_of(raw) {
            MAGIC => Self::Image,
            MAGIC_V1 => Self::LegacyV1,
            magic if magic == MAGIC.swap_bytes() => Self::BigEndian,
            _ => Self::Unknown,
        }
    }
}

/// The first four bytes as they are read by a little-endian target.
pub(crate) fn magic_of(raw: &[u8; HEADER_LEN]) -> u32 {
    u32_at(raw, 0).unwrap_or(0)
}

/// Image version. Displays as `major.minor.revision+build`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Version {
    /// Major.
    pub major: u8,
    /// Minor.
    pub minor: u8,
    /// Revision.
    pub revision: u16,
    /// Build number. MCUboot ignores it in comparisons by default.
    pub build: u32,
}

impl Version {
    /// `true` for 0.0.0 with any build number.
    #[must_use]
    pub const fn is_zero(&self) -> bool {
        self.major == 0 && self.minor == 0 && self.revision == 0
    }

    /// The version stored at `offset`.
    pub(crate) fn read(data: &[u8], offset: u32) -> Option<Self> {
        Some(Self {
            major: u8_at(data, offset)?,
            minor: u8_at(data, offset.checked_add(1)?)?,
            revision: u16_at(data, offset.checked_add(2)?)?,
            build: u32_at(data, offset.checked_add(4)?)?,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            major,
            minor,
            revision,
            build,
        } = self;
        write!(f, "{major}.{minor}.{revision}+{build}")
    }
}

/// Header flags.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flags(u32);

impl Flags {
    /// Position independent. "Not supported" according to MCUboot.
    pub const PIC: u32 = 0x0001;
    /// Encrypted with AES-128. Before MCUboot 1.8.0 the only encryption flag.
    pub const ENCRYPTED_AES128: u32 = 0x0004;
    /// Encrypted with AES-256.
    pub const ENCRYPTED_AES256: u32 = 0x0008;
    /// Part of a split image, not bootable on its own.
    pub const NON_BOOTABLE: u32 = 0x0010;
    /// To be copied to the load address in RAM.
    pub const RAM_LOAD: u32 = 0x0020;
    /// The load address is the flash address the image was built for.
    pub const ROM_FIXED: u32 = 0x0100;
    /// Compressed with LZMA1.
    pub const COMPRESSED_LZMA1: u32 = 0x0200;
    /// Compressed with LZMA2.
    pub const COMPRESSED_LZMA2: u32 = 0x0400;
    /// Compressed after an ARM Thumb filter.
    pub const COMPRESSED_ARM_THUMB: u32 = 0x0800;

    const ENCRYPTED: u32 = Self::ENCRYPTED_AES128 | Self::ENCRYPTED_AES256;
    const LZMA: u32 = Self::COMPRESSED_LZMA1 | Self::COMPRESSED_LZMA2;
    const COMPRESSED: u32 = Self::LZMA | Self::COMPRESSED_ARM_THUMB;
    const KNOWN: u32 = Self::PIC
        | Self::ENCRYPTED
        | Self::NON_BOOTABLE
        | Self::RAM_LOAD
        | Self::ROM_FIXED
        | Self::COMPRESSED;

    /// Flags from the raw word.
    #[must_use]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Raw word.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// `true` if every bit of `mask` is set.
    #[must_use]
    pub const fn contains(self, mask: u32) -> bool {
        self.0 & mask == mask
    }

    /// `true` if an encryption flag is set. It does not prove that the image is encrypted.
    #[must_use]
    pub const fn says_encrypted(self) -> bool {
        self.0 & Self::ENCRYPTED != 0
    }

    /// `true` if a compression flag is set.
    #[must_use]
    pub const fn says_compressed(self) -> bool {
        self.0 & Self::COMPRESSED != 0
    }

    /// Bits without a meaning in MCUboot v2.5.0.
    #[must_use]
    pub const fn unknown(self) -> u32 {
        self.0 & !Self::KNOWN
    }

    pub(crate) const fn encryption_conflict(self) -> bool {
        self.contains(Self::ENCRYPTED)
    }

    pub(crate) const fn compression_conflict(self) -> bool {
        self.contains(Self::LZMA)
    }
}

impl fmt::Debug for Flags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Flags({:#x})", self.0)
    }
}

/// Decoded image header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Header {
    /// Load address. Only meaningful with `RAM_LOAD` or `ROM_FIXED`.
    pub load_address: u32,
    /// Stated size of the header.
    pub header_size: u16,
    /// Stated size of the protected TLV area including its info header, 0 if there is none.
    pub protected_tlv_size: u16,
    /// Size of the image without header.
    pub image_size: u32,
    /// Flags.
    pub flags: Flags,
    /// Version.
    pub version: Version,
    /// Last four bytes. Normally 0.
    pub padding: u32,
}

impl Header {
    /// Decodes the fields. `None` cannot happen for 32 bytes and is not turned into a panic.
    pub(crate) fn parse(raw: &[u8; HEADER_LEN]) -> Option<Self> {
        Some(Self {
            load_address: u32_at(raw, 4)?,
            header_size: u16_at(raw, 8)?,
            protected_tlv_size: u16_at(raw, 10)?,
            image_size: u32_at(raw, 12)?,
            flags: Flags(u32_at(raw, 16)?),
            version: Version::read(raw, 20)?,
            padding: u32_at(raw, 28)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    const RAW: [u8; HEADER_LEN] = [
        0x3D, 0xB8, 0xF3, 0x96, // 0x00 magic
        0x00, 0x10, 0x00, 0x20, // 0x04 load address 0x20001000
        0x20, 0x00, // 0x08 header size 32
        0x0C, 0x00, // 0x0A protected size 12
        0x00, 0x01, 0x00, 0x00, // 0x0C image size 256
        0x24, 0x00, 0x00, 0x00, // 0x10 flags: AES-128, RAM_LOAD
        0x01, 0x02, 0x03, 0x00, // 0x14 version 1.2.3
        0x04, 0x00, 0x00, 0x00, // 0x18 build 4
        0x00, 0x00, 0x00, 0x00, // 0x1C padding
    ];

    #[test]
    fn fields_are_at_their_offsets() {
        let header = Header::parse(&RAW).unwrap();
        assert_eq!(header.load_address, 0x2000_1000);
        assert_eq!(header.header_size, 32);
        assert_eq!(header.protected_tlv_size, 12);
        assert_eq!(header.image_size, 256);
        assert_eq!(header.flags.raw(), 0x24);
        assert_eq!(header.version.to_string(), "1.2.3+4");
        assert_eq!(header.padding, 0);
    }

    #[test]
    fn content_by_magic() {
        assert_eq!(Content::of(&RAW, 0xFF), Content::Image);
        assert_eq!(Content::of(&[0xFF; HEADER_LEN], 0xFF), Content::Erased);
        assert_eq!(Content::of(&[0x00; HEADER_LEN], 0x00), Content::Erased);
        assert_eq!(Content::of(&[0x00; HEADER_LEN], 0xFF), Content::Unknown);

        let mut raw = RAW;
        raw[0] = 0x3C;
        assert_eq!(Content::of(&raw, 0xFF), Content::LegacyV1);
        raw[..4].copy_from_slice(&[0x96, 0xF3, 0xB8, 0x3D]);
        assert_eq!(Content::of(&raw, 0xFF), Content::BigEndian);

        // Erased magic, but the header is not erased as a whole.
        let mut raw = [0xFF; HEADER_LEN];
        raw[31] = 0;
        assert_eq!(Content::of(&raw, 0xFF), Content::Unknown);
    }

    #[test]
    fn flags() {
        let flags = Flags::from_raw(0x1000_0F3D);
        // Known: 0x1 + 0x4 + 0x8 + 0x10 + 0x20 + 0x100 + 0x200 + 0x400 + 0x800 = 0xF3D.
        assert_eq!(flags.unknown(), 0x1000_0000);
        assert!(flags.encryption_conflict());
        assert!(flags.compression_conflict());
        assert!(!Flags::from_raw(Flags::ENCRYPTED_AES256).encryption_conflict());
        assert!(Flags::from_raw(Flags::ENCRYPTED_AES256).says_encrypted());
        assert!(Flags::from_raw(Flags::COMPRESSED_ARM_THUMB).says_compressed());
        assert!(!Flags::from_raw(Flags::RAM_LOAD).says_encrypted());
        assert_eq!(format!("{flags:?}"), "Flags(0x10000f3d)");
    }

    #[test]
    fn zero_version_ignores_the_build_number() {
        let version = |minor, build| Version {
            major: 0,
            minor,
            revision: 0,
            build,
        };
        assert!(version(0, 0).is_zero());
        assert!(version(0, 7).is_zero());
        assert!(!version(1, 0).is_zero());
    }
}
