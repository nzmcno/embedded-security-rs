//! Types of TLV records.

use crate::header::{Flags, Version};

/// Hash algorithm of a hash record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HashKind {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// Algorithm of a signature record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureKind {
    /// RSA-PSS with 2048 bits.
    Rsa2048,
    /// RSA-PSS with 3072 bits.
    Rsa3072,
    /// ECDSA with P-224. "Not supported anymore" according to MCUboot.
    Ecdsa224,
    /// ECDSA with P-256 or P-384. The record does not say which.
    Ecdsa,
    /// Ed25519.
    Ed25519,
}

impl SignatureKind {
    /// Number of variants.
    pub(crate) const COUNT: usize = 5;

    /// Position in tables with [`Self::COUNT`] entries.
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Rsa2048 => 0,
            Self::Rsa3072 => 1,
            Self::Ecdsa224 => 2,
            Self::Ecdsa => 3,
            Self::Ed25519 => 4,
        }
    }
}

/// How the image encryption key is wrapped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EncryptionKind {
    /// RSA-OAEP with 2048 bits.
    Rsa2048,
    /// AES key wrap.
    AesKeyWrap,
    /// ECIES with P-256.
    EcP256,
    /// ECIES with X25519 and SHA-256.
    X25519,
    /// ECIES with X25519 and SHA-512.
    X25519Sha512,
}

/// Type of a TLV record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlvKind {
    /// Hash of the public key.
    KeyHash,
    /// The public key itself.
    PublicKey,
    /// Hash over header, image and protected area.
    Hash(HashKind),
    /// Signature.
    Signature(SignatureKind),
    /// Marker: the signature covers the image instead of its hash.
    PureMarker,
    /// Wrapped image encryption key.
    Encryption(EncryptionKind),
    /// Minimum version of another image.
    Dependency,
    /// Security counter.
    SecurityCounter,
    /// Measured boot record.
    BootRecord,
    /// Size of the decompressed image.
    DecompressedSize,
    /// Hash of the decompressed image.
    DecompressedHash,
    /// Signature of the decompressed image.
    DecompressedSignature,
    /// Size of the compressed image after decryption.
    DecryptedSize,
    /// Vendor UUID.
    VendorId,
    /// Device class UUID.
    ClassId,
    /// Type in the range reserved for vendors: low byte 0xA0 to 0xFF, except 0xFFFF.
    Vendor(u16),
    /// Any other type.
    Unknown(u16),
}

impl TlvKind {
    /// Kind for a raw type. All 16 bits count, as in the bootloader.
    #[must_use]
    pub const fn from_raw(raw: u16) -> Self {
        match raw {
            0x01 => Self::KeyHash,
            0x02 => Self::PublicKey,
            0x10 => Self::Hash(HashKind::Sha256),
            0x11 => Self::Hash(HashKind::Sha384),
            0x12 => Self::Hash(HashKind::Sha512),
            0x20 => Self::Signature(SignatureKind::Rsa2048),
            0x21 => Self::Signature(SignatureKind::Ecdsa224),
            0x22 => Self::Signature(SignatureKind::Ecdsa),
            0x23 => Self::Signature(SignatureKind::Rsa3072),
            0x24 => Self::Signature(SignatureKind::Ed25519),
            0x25 => Self::PureMarker,
            0x30 => Self::Encryption(EncryptionKind::Rsa2048),
            0x31 => Self::Encryption(EncryptionKind::AesKeyWrap),
            0x32 => Self::Encryption(EncryptionKind::EcP256),
            0x33 => Self::Encryption(EncryptionKind::X25519),
            0x34 => Self::Encryption(EncryptionKind::X25519Sha512),
            0x40 => Self::Dependency,
            0x50 => Self::SecurityCounter,
            0x60 => Self::BootRecord,
            0x70 => Self::DecompressedSize,
            0x71 => Self::DecompressedHash,
            0x72 => Self::DecompressedSignature,
            0x73 => Self::DecryptedSize,
            0x74 => Self::VendorId,
            0x75 => Self::ClassId,
            0xFFFF => Self::Unknown(raw),
            _ if raw & 0xFF >= 0xA0 => Self::Vendor(raw),
            _ => Self::Unknown(raw),
        }
    }

    /// Raw type.
    #[must_use]
    pub const fn to_raw(self) -> u16 {
        match self {
            Self::KeyHash => 0x01,
            Self::PublicKey => 0x02,
            Self::Hash(HashKind::Sha256) => 0x10,
            Self::Hash(HashKind::Sha384) => 0x11,
            Self::Hash(HashKind::Sha512) => 0x12,
            Self::Signature(SignatureKind::Rsa2048) => 0x20,
            Self::Signature(SignatureKind::Ecdsa224) => 0x21,
            Self::Signature(SignatureKind::Ecdsa) => 0x22,
            Self::Signature(SignatureKind::Rsa3072) => 0x23,
            Self::Signature(SignatureKind::Ed25519) => 0x24,
            Self::PureMarker => 0x25,
            Self::Encryption(EncryptionKind::Rsa2048) => 0x30,
            Self::Encryption(EncryptionKind::AesKeyWrap) => 0x31,
            Self::Encryption(EncryptionKind::EcP256) => 0x32,
            Self::Encryption(EncryptionKind::X25519) => 0x33,
            Self::Encryption(EncryptionKind::X25519Sha512) => 0x34,
            Self::Dependency => 0x40,
            Self::SecurityCounter => 0x50,
            Self::BootRecord => 0x60,
            Self::DecompressedSize => 0x70,
            Self::DecompressedHash => 0x71,
            Self::DecompressedSignature => 0x72,
            Self::DecryptedSize => 0x73,
            Self::VendorId => 0x74,
            Self::ClassId => 0x75,
            Self::Vendor(raw) | Self::Unknown(raw) => raw,
        }
    }

    /// `true` if MCUboot built with `MCUBOOT_USE_TLV_ALLOW_LIST` accepts the type outside the
    /// protected area. [`Self::PureMarker`] is included, although only builds for pure signatures
    /// accept it. Of the two X25519 types a build accepts only its own.
    #[must_use]
    pub const fn is_on_allow_list(self) -> bool {
        matches!(
            self,
            Self::KeyHash
                | Self::PublicKey
                | Self::Hash(_)
                | Self::Signature(_)
                | Self::PureMarker
                | Self::Encryption(_)
        )
    }

    /// `false` if a record of this known kind cannot have this length. Kinds of variable length and
    /// unknown kinds accept every length.
    pub(crate) const fn length_fits(self, len: u16, flags: Flags) -> bool {
        match self {
            Self::KeyHash | Self::DecompressedHash => matches!(len, 32 | 48 | 64),
            Self::Hash(HashKind::Sha256) => len == 32,
            Self::Hash(HashKind::Sha384) => len == 48,
            Self::Hash(HashKind::Sha512) | Self::Signature(SignatureKind::Ed25519) => len == 64,
            Self::Signature(SignatureKind::Rsa2048) => len == 256,
            Self::Signature(SignatureKind::Rsa3072) => len == 384,
            Self::Signature(SignatureKind::Ecdsa) => matches!(len, 1..=128),
            Self::PureMarker => len == 1,
            Self::Encryption(kind) => encryption_length_fits(kind, len, flags),
            Self::Dependency => len == 12,
            Self::SecurityCounter | Self::DecompressedSize | Self::DecryptedSize => len == 4,
            Self::VendorId | Self::ClassId => len == 16,
            Self::PublicKey
            | Self::Signature(SignatureKind::Ecdsa224)
            | Self::BootRecord
            | Self::DecompressedSignature => len != 0,
            Self::Vendor(_) | Self::Unknown(_) => true,
        }
    }
}

/// Length for the key size in the flags. Without a clear flag both lengths fit.
const fn encryption_length_fits(kind: EncryptionKind, len: u16, flags: Flags) -> bool {
    let (aes128, aes256) = match kind {
        EncryptionKind::Rsa2048 => (256, 256),
        EncryptionKind::AesKeyWrap => (24, 40),
        EncryptionKind::EcP256 => (113, 129),
        EncryptionKind::X25519 => (80, 96),
        EncryptionKind::X25519Sha512 => (112, 128),
    };
    let only_128 = flags.contains(Flags::ENCRYPTED_AES128) && !flags.encryption_conflict();
    let only_256 = flags.contains(Flags::ENCRYPTED_AES256) && !flags.encryption_conflict();
    (len == aes128 && !only_256) || (len == aes256 && !only_128)
}

/// Area a record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlvArea {
    /// Covered by hash and signature.
    Protected,
    /// Not covered. Anyone who can change the file can change it.
    Unprotected,
}

/// Decoded contents of the few kinds where the value matters and is not sensitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TlvValue {
    /// Not decoded: other kind, or wrong length.
    NotDecoded,
    /// Security counter.
    SecurityCounter(u32),
    /// Dependency on another image.
    Dependency {
        /// Index of the other image, from 0.
        image: u8,
        /// Minimum version.
        version: Version,
    },
    /// Byte of the marker for pure signatures. Only 1 is valid.
    PureMarker(u8),
    /// Size of the decompressed image.
    DecompressedSize(u32),
}

/// One TLV record. Holds position, type and length, not the contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Tlv {
    /// Type.
    pub kind: TlvKind,
    /// Area, decided as MCUboot does: by the position of the contents. A record without contents at
    /// the very end of the protected area is therefore "unprotected".
    pub area: TlvArea,
    /// Offset of the contents in the input.
    pub offset: u32,
    /// Length of the contents.
    pub len: u16,
    /// The record starts in the protected area and ends behind it. See
    /// [`crate::Finding::TlvCrossesAreas`].
    pub crosses_areas: bool,
    /// Decoded contents, for a few kinds.
    pub value: TlvValue,
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONE: Flags = Flags::from_raw(0);
    const AES128: Flags = Flags::from_raw(Flags::ENCRYPTED_AES128);
    const AES256: Flags = Flags::from_raw(Flags::ENCRYPTED_AES256);

    #[test]
    fn every_raw_type_round_trips() {
        for raw in 0..=u16::MAX {
            assert_eq!(TlvKind::from_raw(raw).to_raw(), raw);
        }
    }

    #[test]
    fn vendor_range() {
        assert_eq!(TlvKind::from_raw(0x009F), TlvKind::Unknown(0x009F));
        assert_eq!(TlvKind::from_raw(0x00A0), TlvKind::Vendor(0x00A0));
        assert_eq!(TlvKind::from_raw(0x00FF), TlvKind::Vendor(0x00FF));
        assert_eq!(TlvKind::from_raw(0x0100), TlvKind::Unknown(0x0100));
        assert_eq!(TlvKind::from_raw(0xFFFE), TlvKind::Vendor(0xFFFE));
        assert_eq!(TlvKind::from_raw(0xFFFF), TlvKind::Unknown(0xFFFF));
    }

    #[test]
    fn the_high_byte_counts() {
        assert_eq!(TlvKind::from_raw(0x0110), TlvKind::Unknown(0x0110));
        assert_eq!(TlvKind::from_raw(0x0120), TlvKind::Unknown(0x0120));
    }

    #[test]
    fn signature_indices_are_distinct() {
        let mut seen = [false; SignatureKind::COUNT];
        for raw in 0x20..=0x24 {
            let TlvKind::Signature(kind) = TlvKind::from_raw(raw) else {
                panic!("{raw:#x} is a signature");
            };
            assert!(!seen[kind.index()]);
            seen[kind.index()] = true;
        }
        assert_eq!(seen, [true; SignatureKind::COUNT]);
    }

    #[test]
    fn lengths() {
        let fits = |raw, len| TlvKind::from_raw(raw).length_fits(len, NONE);
        assert!(fits(0x10, 32) && !fits(0x10, 31) && !fits(0x10, 48));
        assert!(fits(0x20, 256) && !fits(0x20, 384));
        assert!(fits(0x22, 72) && fits(0x22, 128) && !fits(0x22, 0) && !fits(0x22, 129));
        assert!(fits(0x24, 64) && !fits(0x24, 63));
        assert!(fits(0x40, 12) && !fits(0x40, 8));
        assert!(fits(0x50, 4) && !fits(0x50, 0) && !fits(0x50, 5));
        assert!(fits(0x74, 16) && !fits(0x75, 4));
        assert!(fits(0x00A0, 0) && fits(0x0110, 7));
    }

    #[test]
    fn encryption_length_follows_the_flags() {
        let kw = TlvKind::from_raw(0x31);
        assert!(kw.length_fits(24, AES128) && !kw.length_fits(40, AES128));
        assert!(!kw.length_fits(24, AES256) && kw.length_fits(40, AES256));
        assert!(kw.length_fits(24, NONE) && kw.length_fits(40, NONE));
        assert!(!kw.length_fits(32, NONE));
        let rsa = TlvKind::from_raw(0x30);
        assert!(rsa.length_fits(256, AES128) && rsa.length_fits(256, AES256));
    }

    #[test]
    fn allow_list() {
        for raw in [0x01, 0x02, 0x10, 0x11, 0x12, 0x20, 0x24, 0x25, 0x30, 0x34] {
            assert!(TlvKind::from_raw(raw).is_on_allow_list(), "{raw:#x}");
        }
        for raw in [0x40, 0x50, 0x60, 0x70, 0x74, 0x00A0, 0x0110] {
            assert!(!TlvKind::from_raw(raw).is_on_allow_list(), "{raw:#x}");
        }
    }
}
