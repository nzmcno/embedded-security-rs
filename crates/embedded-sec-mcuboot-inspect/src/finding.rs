//! Findings with stable codes.

use core::fmt;

use crate::context::MaxAlign;
use crate::header::HEADER_LEN;
use crate::trailer::{SwapType, TrailerNotChecked};

/// Capacity of [`FindingList`]. `docs/design.md` derives an upper bound of 62 per report.
pub const MAX_FINDINGS: usize = 64;

/// Severity of a finding. The rating is this crate's own judgement, not MCUboot's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Information.
    Info,
    /// Unusual, or weaker than it could be.
    Low,
    /// MCUboot v2.5.0 refuses the image in at least one common configuration or ignores a stated
    /// property, the slot is about to change, or part of the input was not analysed.
    Medium,
    /// Anyone can change the image or a protected property unnoticed, a key may be readable, or no
    /// statement about the signature is possible.
    High,
}

/// Flag byte of the trailer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrailerFlag {
    /// `image_ok`.
    ImageOk,
    /// `copy_done`.
    CopyDone,
}

/// One finding. Values are offsets, counts, sizes and header fields, never record contents.
///
/// "Refuses" and "ignores" refer to MCUboot v2.5.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding {
    /// The input is longer than the stated slot. The rest was not analysed.
    InputBeyondSlot {
        /// Ignored bytes.
        ignored: u32,
    },
    /// Stated to be a whole slot, but shorter than the stated slot size.
    InputIncomplete {
        /// Bytes supplied.
        supplied: u32,
        /// Stated size.
        slot_size: u32,
    },

    /// The place of the image header is erased: there is no image.
    NoImage,
    /// Image format from before MCUboot 1.0. Not analysed.
    LegacyMagic,
    /// Image for a big-endian target. Not analysed.
    BigEndianImage,
    /// No image header. Other data, a wrong image offset, or encrypted flash.
    UnknownContent {
        /// First four bytes as little-endian number.
        magic: u32,
    },

    /// The stated header size is smaller than the header.
    HeaderSizeInvalid {
        /// Stated size.
        size: u16,
    },
    /// The stated sizes do not fit into 32 bits.
    SizeOverflow,
    /// The image with its TLV area is larger than the slot.
    ImageExceedsSlot {
        /// End of the image, as far as it was followed.
        end: u32,
        /// Size of the slot.
        slot_size: u32,
    },
    /// The input ends before the TLV area does.
    Truncated {
        /// Bytes needed, as far as the sizes were followed.
        needed: u32,
        /// Bytes supplied.
        actual: u32,
    },
    /// The image reaches into the trailer. The first update or swap would damage one of them.
    ImageOverlapsTrailer {
        /// End of the TLV area.
        end: u32,
        /// Start of the known part of the trailer.
        limit: u32,
    },
    /// Both AES flags are set. Refused.
    EncryptionFlagsConflict,
    /// Both LZMA flags are set. Refused.
    CompressionFlagsConflict,
    /// Marked as not bootable. Refused for booting.
    NonBootable,
    /// Position independent flag, which MCUboot calls "not supported".
    PicFlag,
    /// Flags without a known meaning.
    UnknownFlags {
        /// The unknown bits.
        flags: u32,
    },
    /// Version 0.0.0, so a comparison of versions cannot tell old from new.
    VersionZero,
    /// The last four header bytes are not 0.
    HeaderPadding {
        /// Their value.
        value: u32,
    },

    /// No TLV info header where one must be.
    TlvAreaMissing {
        /// Expected offset. What was found there is not shown: a damaged size can point anywhere.
        offset: u32,
    },
    /// Header and protected area state different sizes. Refused.
    ProtectedSizeMismatch {
        /// Size in the header.
        header: u16,
        /// Size in the area, 0 if there is none.
        area: u16,
    },
    /// The stated total of the unprotected area is smaller than its own info header.
    TlvTotalInvalid {
        /// Stated total.
        total: u16,
    },
    /// A record does not fit into the area. The records behind it were not read. Refused.
    TlvMalformed {
        /// Offset of the record.
        offset: u32,
    },
    /// A record starts in the protected area and ends behind it. Bytes that the signature does not
    /// cover then decide how the rest is read.
    TlvCrossesAreas {
        /// Offset of its contents.
        offset: u32,
    },
    /// Hash or signature records in the protected area. They would have to cover themselves, so
    /// they cannot be right.
    RecordCoversItself {
        /// Number of records.
        count: u32,
        /// Offset of the contents of the first one.
        offset: u32,
    },
    /// Known records with a length that does not fit their type.
    TlvLengthUnexpected {
        /// Number of records.
        count: u32,
        /// Offset of the contents of the first one.
        offset: u32,
    },
    /// Unprotected records that a bootloader with TLV allow list refuses. The list is on by default
    /// in the Zephyr port.
    TlvNotOnAllowList {
        /// Number of records.
        count: u32,
        /// Raw type of the first one.
        first: u16,
    },
    /// Records of unknown type.
    UnknownTlvs {
        /// Number of records.
        count: u32,
        /// Raw type of the first one.
        first: u16,
    },
    /// Records with types reserved for vendors.
    VendorTlvs {
        /// Number of records.
        count: u32,
    },

    /// The records could not be read completely, or no signature record has a possible place and
    /// length. Treat the image as not signed.
    SignatureUndetermined,
    /// Neither signature nor hash.
    Unsigned,
    /// A hash, but no signature. Anyone can change the image and compute the hash again.
    HashOnly,
    /// A signature, but no hash and no valid marker for a pure signature. Refused.
    HashMissing,
    /// Signatures without key hash or public key in front of them. The bootloader ignores them,
    /// unless its key is built in.
    KeyIdMissing {
        /// Number of signatures.
        count: u32,
    },
    /// The first marker for a pure signature is not a single byte with value 1.
    PureMarkerInvalid,
    /// The signature is marked as covering the image instead of its hash. Only bootloaders built
    /// for pure signatures accept it.
    PureSignature,
    /// ECDSA with P-224. "Not supported anymore" according to MCUboot.
    ObsoleteSignatureType,
    /// RSA with 2048 bits: 112 bits of strength, which NIST SP 800-57 part 1 rev. 5 does not accept
    /// for new signatures from 2031. MCUboot supports it without remark.
    Rsa2048Signature,
    /// More than one signature. The type and the keys of the bootloader decide which one counts.
    MultipleSignatures {
        /// Number of signatures.
        count: u32,
    },
    /// More than one hash. The bootloader checks only those of its own type.
    MultipleHashes {
        /// Number of hashes.
        count: u32,
    },

    /// No security counter. An old image with a valid signature cannot be told by it.
    SecurityCounterMissing,
    /// A security counter outside the protected area. The signature does not cover it.
    SecurityCounterUnprotected,
    /// The security counter is 0, the lowest value.
    SecurityCounterZero,
    /// More than one security counter. The first one in the protected area is stored, all are
    /// compared.
    SecurityCounterDuplicate {
        /// Number of counters.
        count: u32,
    },
    /// Dependencies outside the protected area. Ignored without a message.
    DependencyUnprotected {
        /// Number of dependencies.
        count: u32,
    },

    /// Flag for encryption, but no wrapped key.
    EncryptedWithoutKey,
    /// Wrapped key, but no flag. The bootloader takes the image for plain text.
    KeyWithoutEncryptedFlag,
    /// The image is marked as encrypted. Whether it is, was not checked: `imgtool --clear` sets the
    /// flag and leaves the image in plain text.
    EncryptedNotChecked,
    /// More than one wrapped key. The bootloader uses the first one of its own type.
    MultipleEncryptionKeys {
        /// Number of keys.
        count: u32,
    },
    /// Flag for compression without size and hash of the decompressed image, or such records
    /// without the flag.
    CompressionInconsistent,

    /// The trailer was not read.
    TrailerNotChecked(TrailerNotChecked),
    /// The trailer flags cannot be located: no valid magic and no stated alignment.
    TrailerLayoutUnknown,
    /// The trailer magic is neither valid nor erased.
    TrailerMagicBad,
    /// The trailer was written for another alignment than the stated one.
    TrailerAlignMismatch {
        /// Alignment stated by the caller.
        stated: MaxAlign,
        /// Alignment in the magic.
        found: MaxAlign,
    },
    /// A flag byte is neither erased nor 1.
    TrailerFlagBad(TrailerFlag),
    /// The place where MCUboot stores the image encryption keys during a swap holds data. They are
    /// stored in plain text unless it was built with `MCUBOOT_SWAP_SAVE_ENCTLV`. Can also be other
    /// data, for example of an older image.
    TrailerKeysPossible,
    /// The swap information has an unknown type.
    SwapTypeInvalid,
    /// Primary slot: a swap was started and not finished. It goes on at the next boot, unless the
    /// secondary slot has a good magic. Not raised for the secondary slot, where the same fields
    /// are a normal request for an update, nor without a stated slot role.
    SwapInterrupted(SwapType),
    /// The next boot goes back to the previous image, or erases this one with direct-xip or RAM
    /// load. See [`crate::NextBoot::Revert`].
    RevertPending,
    /// The trailer is valid, but the image is not confirmed. As an update it is a test: it is
    /// reverted unless the application confirms it.
    UnconfirmedImage,
    /// The next boot installs this image for good.
    PermanentUpdate,
    /// The meaning of the trailer depends on the slot, which was not stated.
    SlotRoleUnknown,

    /// Data behind the image that is not erased: remains of a longer image, the swap status, or
    /// something hidden there. No signature covers it.
    TrailingData {
        /// Offset of the first such byte.
        offset: u32,
        /// Number of bytes.
        bytes: u32,
    },
    /// Data in a slot whose header is erased, for example the rest of a removed image.
    ResidualData {
        /// Offset of the first such byte.
        offset: u32,
        /// Number of bytes.
        bytes: u32,
    },
    /// Data in front of the stated image offset.
    LeadingData {
        /// Number of bytes that are not erased.
        bytes: u32,
    },
}

impl Finding {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InputBeyondSlot { .. } => "INPUT_BEYOND_SLOT",
            Self::InputIncomplete { .. } => "INPUT_INCOMPLETE",
            Self::NoImage => "NO_IMAGE",
            Self::LegacyMagic => "LEGACY_MAGIC",
            Self::BigEndianImage => "BIG_ENDIAN_IMAGE",
            Self::UnknownContent { .. } => "UNKNOWN_CONTENT",
            Self::HeaderSizeInvalid { .. } => "HEADER_SIZE_INVALID",
            Self::SizeOverflow => "SIZE_OVERFLOW",
            Self::ImageExceedsSlot { .. } => "IMAGE_EXCEEDS_SLOT",
            Self::Truncated { .. } => "TRUNCATED",
            Self::ImageOverlapsTrailer { .. } => "IMAGE_OVERLAPS_TRAILER",
            Self::EncryptionFlagsConflict => "ENCRYPTION_FLAGS_CONFLICT",
            Self::CompressionFlagsConflict => "COMPRESSION_FLAGS_CONFLICT",
            Self::NonBootable => "NON_BOOTABLE",
            Self::PicFlag => "PIC_FLAG",
            Self::UnknownFlags { .. } => "UNKNOWN_FLAGS",
            Self::VersionZero => "VERSION_ZERO",
            Self::HeaderPadding { .. } => "HEADER_PADDING",
            Self::TlvAreaMissing { .. } => "TLV_AREA_MISSING",
            Self::ProtectedSizeMismatch { .. } => "PROTECTED_SIZE_MISMATCH",
            Self::TlvTotalInvalid { .. } => "TLV_TOTAL_INVALID",
            Self::TlvMalformed { .. } => "TLV_MALFORMED",
            Self::TlvCrossesAreas { .. } => "TLV_CROSSES_AREAS",
            Self::RecordCoversItself { .. } => "RECORD_COVERS_ITSELF",
            Self::TlvLengthUnexpected { .. } => "TLV_LENGTH_UNEXPECTED",
            Self::TlvNotOnAllowList { .. } => "TLV_NOT_ON_ALLOW_LIST",
            Self::UnknownTlvs { .. } => "UNKNOWN_TLVS",
            Self::VendorTlvs { .. } => "VENDOR_TLVS",
            Self::SignatureUndetermined => "SIGNATURE_UNDETERMINED",
            Self::Unsigned => "UNSIGNED",
            Self::HashOnly => "HASH_ONLY",
            Self::HashMissing => "HASH_MISSING",
            Self::KeyIdMissing { .. } => "KEY_ID_MISSING",
            Self::PureMarkerInvalid => "PURE_MARKER_INVALID",
            Self::PureSignature => "PURE_SIGNATURE",
            Self::ObsoleteSignatureType => "OBSOLETE_SIGNATURE_TYPE",
            Self::Rsa2048Signature => "RSA_2048_SIGNATURE",
            Self::MultipleSignatures { .. } => "MULTIPLE_SIGNATURES",
            Self::MultipleHashes { .. } => "MULTIPLE_HASHES",
            Self::SecurityCounterMissing => "SECURITY_COUNTER_MISSING",
            Self::SecurityCounterUnprotected => "SECURITY_COUNTER_UNPROTECTED",
            Self::SecurityCounterZero => "SECURITY_COUNTER_ZERO",
            Self::SecurityCounterDuplicate { .. } => "SECURITY_COUNTER_DUPLICATE",
            Self::DependencyUnprotected { .. } => "DEPENDENCY_UNPROTECTED",
            Self::EncryptedWithoutKey => "ENCRYPTED_WITHOUT_KEY",
            Self::KeyWithoutEncryptedFlag => "KEY_WITHOUT_ENCRYPTED_FLAG",
            Self::EncryptedNotChecked => "ENCRYPTED_NOT_CHECKED",
            Self::MultipleEncryptionKeys { .. } => "MULTIPLE_ENCRYPTION_KEYS",
            Self::CompressionInconsistent => "COMPRESSION_INCONSISTENT",
            Self::TrailerNotChecked(_) => "TRAILER_NOT_CHECKED",
            Self::TrailerLayoutUnknown => "TRAILER_LAYOUT_UNKNOWN",
            Self::TrailerMagicBad => "TRAILER_MAGIC_BAD",
            Self::TrailerAlignMismatch { .. } => "TRAILER_ALIGN_MISMATCH",
            Self::TrailerFlagBad(_) => "TRAILER_FLAG_BAD",
            Self::TrailerKeysPossible => "TRAILER_KEYS_POSSIBLE",
            Self::SwapTypeInvalid => "SWAP_TYPE_INVALID",
            Self::SwapInterrupted(_) => "SWAP_INTERRUPTED",
            Self::RevertPending => "REVERT_PENDING",
            Self::UnconfirmedImage => "UNCONFIRMED_IMAGE",
            Self::PermanentUpdate => "PERMANENT_UPDATE",
            Self::SlotRoleUnknown => "SLOT_ROLE_UNKNOWN",
            Self::TrailingData { .. } => "TRAILING_DATA",
            Self::ResidualData { .. } => "RESIDUAL_DATA",
            Self::LeadingData { .. } => "LEADING_DATA",
        }
    }

    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::TlvCrossesAreas { .. }
            | Self::SignatureUndetermined
            | Self::Unsigned
            | Self::HashOnly
            | Self::SecurityCounterUnprotected
            | Self::TrailerKeysPossible => Severity::High,
            Self::LegacyMagic
            | Self::BigEndianImage
            | Self::UnknownContent { .. }
            | Self::HeaderSizeInvalid { .. }
            | Self::SizeOverflow
            | Self::ImageExceedsSlot { .. }
            | Self::Truncated { .. }
            | Self::ImageOverlapsTrailer { .. }
            | Self::EncryptionFlagsConflict
            | Self::CompressionFlagsConflict
            | Self::NonBootable
            | Self::TlvAreaMissing { .. }
            | Self::ProtectedSizeMismatch { .. }
            | Self::TlvTotalInvalid { .. }
            | Self::TlvMalformed { .. }
            | Self::RecordCoversItself { .. }
            | Self::TlvLengthUnexpected { .. }
            | Self::TlvNotOnAllowList { .. }
            | Self::HashMissing
            | Self::KeyIdMissing { .. }
            | Self::PureMarkerInvalid
            | Self::ObsoleteSignatureType
            | Self::DependencyUnprotected { .. }
            | Self::EncryptedWithoutKey
            | Self::KeyWithoutEncryptedFlag
            | Self::TrailerMagicBad
            | Self::TrailerAlignMismatch { .. }
            | Self::TrailerFlagBad(_)
            | Self::SwapInterrupted(_)
            | Self::RevertPending => Severity::Medium,
            Self::InputBeyondSlot { .. }
            | Self::InputIncomplete { .. }
            | Self::UnknownFlags { .. }
            | Self::VersionZero
            | Self::UnknownTlvs { .. }
            | Self::Rsa2048Signature
            | Self::MultipleSignatures { .. }
            | Self::MultipleHashes { .. }
            | Self::SecurityCounterMissing
            | Self::SecurityCounterZero
            | Self::SecurityCounterDuplicate { .. }
            | Self::MultipleEncryptionKeys { .. }
            | Self::CompressionInconsistent
            | Self::TrailerLayoutUnknown
            | Self::SwapTypeInvalid
            | Self::UnconfirmedImage
            | Self::TrailingData { .. }
            | Self::ResidualData { .. }
            | Self::LeadingData { .. } => Severity::Low,
            Self::NoImage
            | Self::PicFlag
            | Self::HeaderPadding { .. }
            | Self::VendorTlvs { .. }
            | Self::PureSignature
            | Self::EncryptedNotChecked
            | Self::TrailerNotChecked(_)
            | Self::PermanentUpdate
            | Self::SlotRoleUnknown => Severity::Info,
        }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match *self {
            Self::InputBeyondSlot { ignored } => {
                write!(f, "{ignored} bytes behind the stated slot were ignored")
            }
            Self::InputIncomplete {
                supplied,
                slot_size,
            } => write!(f, "only {supplied} of {slot_size} bytes were supplied"),
            Self::NoImage => f.write_str("no image, the header is erased"),
            Self::LegacyMagic => f.write_str("image format from before MCUboot 1.0, not analysed"),
            Self::BigEndianImage => f.write_str("image for a big-endian target, not analysed"),
            Self::UnknownContent { magic } => write!(
                f,
                "no image header ({magic:#010x}); other data, wrong offset or encrypted flash"
            ),
            Self::HeaderSizeInvalid { size } => {
                write!(f, "stated header size {size} is below {HEADER_LEN}")
            }
            Self::SizeOverflow => f.write_str("the stated sizes exceed 32 bits"),
            Self::ImageExceedsSlot { end, slot_size } => {
                write!(f, "image ends at {end:#x}, slot at {slot_size:#x}")
            }
            Self::Truncated { needed, actual } => {
                write!(f, "at least {needed} bytes needed, {actual} supplied")
            }
            Self::ImageOverlapsTrailer { end, limit } => {
                write!(
                    f,
                    "image ends at {end:#x}, the trailer starts at or below {limit:#x}"
                )
            }
            Self::EncryptionFlagsConflict => f.write_str("both AES flags are set"),
            Self::CompressionFlagsConflict => f.write_str("both LZMA flags are set"),
            Self::NonBootable => f.write_str("the image is marked as not bootable"),
            Self::PicFlag => f.write_str("the PIC flag is set, which MCUboot does not support"),
            Self::UnknownFlags { flags } => write!(f, "unknown header flags {flags:#x}"),
            Self::VersionZero => f.write_str("the version is 0.0.0"),
            Self::HeaderPadding { value } => write!(f, "header padding is {value:#x}, not 0"),
            Self::TlvAreaMissing { offset } => write!(f, "no TLV info header at {offset:#x}"),
            Self::ProtectedSizeMismatch { header, area } => write!(
                f,
                "protected area has {area} bytes, the header states {header}"
            ),
            Self::TlvTotalInvalid { total } => {
                write!(f, "stated size {total} of the TLV area is below 4")
            }
            Self::TlvMalformed { offset } => write!(
                f,
                "the record at {offset:#x} does not fit; it and the rest were not read"
            ),
            Self::TlvCrossesAreas { offset } => write!(
                f,
                "the record at {offset:#x} runs from the protected into the unprotected area"
            ),
            Self::RecordCoversItself { count, offset } => write!(
                f,
                "{count} hash or signature records in the area they cover, first at {offset:#x}"
            ),
            Self::TlvLengthUnexpected { count, offset } => write!(
                f,
                "{count} records with a wrong length, first at {offset:#x}"
            ),
            Self::TlvNotOnAllowList { count, first } => write!(
                f,
                "{count} unprotected records that an allow list refuses, first type {first:#06x}"
            ),
            Self::UnknownTlvs { count, first } => {
                write!(f, "{count} records of unknown type, first {first:#06x}")
            }
            Self::VendorTlvs { count } => write!(f, "{count} vendor records"),
            Self::SignatureUndetermined => {
                f.write_str("no usable statement about a signature; treat the image as not signed")
            }
            Self::Unsigned => f.write_str("the image has neither signature nor hash"),
            Self::HashOnly => {
                f.write_str("the image has a hash but no signature; anyone can replace it")
            }
            Self::HashMissing => f.write_str("the image has a signature but no hash"),
            Self::KeyIdMissing { count } => {
                write!(f, "{count} signatures without key hash or public key")
            }
            Self::PureMarkerInvalid => f.write_str("the marker for a pure signature is invalid"),
            Self::PureSignature => {
                f.write_str("pure signature; the bootloader must be built for it")
            }
            Self::ObsoleteSignatureType => {
                f.write_str("ECDSA P-224 signature, no longer supported by MCUboot")
            }
            Self::Rsa2048Signature => {
                f.write_str("RSA-2048 signature, 112 bits of strength; plan a stronger key")
            }
            Self::MultipleSignatures { count } => write!(f, "{count} signatures"),
            Self::MultipleHashes { count } => write!(f, "{count} hashes"),
            Self::SecurityCounterMissing => f.write_str("no security counter"),
            Self::SecurityCounterUnprotected => {
                f.write_str("a security counter is not covered by the signature")
            }
            Self::SecurityCounterZero => f.write_str("the security counter is 0"),
            Self::SecurityCounterDuplicate { count } => write!(f, "{count} security counters"),
            Self::DependencyUnprotected { count } => write!(
                f,
                "{count} dependencies outside the protected area, which MCUboot ignores"
            ),
            Self::EncryptedWithoutKey => {
                f.write_str("marked as encrypted, but there is no wrapped key")
            }
            Self::KeyWithoutEncryptedFlag => {
                f.write_str("there is a wrapped key, but the image is not marked as encrypted")
            }
            Self::EncryptedNotChecked => {
                f.write_str("marked as encrypted; whether it is, was not checked")
            }
            Self::MultipleEncryptionKeys { count } => write!(f, "{count} wrapped keys"),
            Self::CompressionInconsistent => {
                f.write_str("compression flag and compression records do not fit together")
            }
            Self::TrailerNotChecked(reason) => f.write_str(match reason {
                TrailerNotChecked::ImageOnly => "image file without trailer",
                TrailerNotChecked::InputUnknown => "not known whether the input is a whole slot",
                TrailerNotChecked::InputIncomplete => "the end of the slot is missing",
                TrailerNotChecked::SlotTooSmall => "the slot is too small for a trailer",
            }),
            Self::TrailerLayoutUnknown => {
                f.write_str("trailer flags not read; state the alignment of the bootloader")
            }
            Self::TrailerMagicBad => f.write_str("the trailer magic is invalid"),
            Self::TrailerAlignMismatch { stated, found } => write!(
                f,
                "trailer for alignment {}, bootloader with {}",
                found.bytes(),
                stated.bytes()
            ),
            Self::TrailerFlagBad(flag) => write!(
                f,
                "{} is neither erased nor 1",
                match flag {
                    TrailerFlag::ImageOk => "image_ok",
                    TrailerFlag::CopyDone => "copy_done",
                }
            ),
            Self::TrailerKeysPossible => {
                f.write_str("the trailer may hold image encryption keys in plain text")
            }
            Self::SwapTypeInvalid => f.write_str("unknown swap type"),
            Self::SwapInterrupted(kind) => write!(
                f,
                "a {} swap was started and not finished",
                match kind {
                    SwapType::Test => "test",
                    SwapType::Permanent => "permanent",
                    SwapType::Revert => "revert",
                    SwapType::None | SwapType::Unknown => "unknown",
                }
            ),
            Self::RevertPending => {
                f.write_str("the next boot returns to the previous image or erases this one")
            }
            Self::UnconfirmedImage => f.write_str("the image is not confirmed"),
            Self::PermanentUpdate => f.write_str("the next boot installs this image for good"),
            Self::SlotRoleUnknown => {
                f.write_str("state primary or secondary slot to interpret the trailer")
            }
            Self::TrailingData { offset, bytes } => write!(
                f,
                "{bytes} bytes behind the image are not erased, first at {offset:#x}"
            ),
            Self::ResidualData { offset, bytes } => write!(
                f,
                "{bytes} bytes in a slot without image are not erased, first at {offset:#x}"
            ),
            Self::LeadingData { bytes } => {
                write!(f, "{bytes} bytes in front of the image are not erased")
            }
        }
    }
}

/// Fixed-capacity list of findings.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FindingList {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
    dropped: u32,
}

impl FindingList {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_FINDINGS],
            len: 0,
            dropped: 0,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = Some(finding);
                self.len += 1;
            }
            None => self.dropped = self.dropped.saturating_add(1),
        }
    }

    pub(crate) fn push_if(&mut self, condition: bool, finding: Finding) {
        if condition {
            self.push(finding);
        }
    }

    /// Findings in the order in which they were raised.
    pub fn iter(&self) -> FindingIter<'_> {
        FindingIter {
            inner: self.items.iter().flatten(),
        }
    }

    /// Number of findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if there are none. That does not mean that the signature is valid.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Findings that did not fit. Always 0 by design.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Highest severity, `None` for an empty list.
    #[must_use]
    pub fn max_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl fmt::Debug for FindingList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

impl<'a> IntoIterator for &'a FindingList {
    type Item = &'a Finding;
    type IntoIter = FindingIter<'a>;

    fn into_iter(self) -> FindingIter<'a> {
        self.iter()
    }
}

/// Iterator over a [`FindingList`].
#[derive(Debug, Clone)]
pub struct FindingIter<'a> {
    inner: core::iter::Flatten<core::slice::Iter<'a, Option<Finding>>>,
}

impl<'a> Iterator for FindingIter<'a> {
    type Item = &'a Finding;

    fn next(&mut self) -> Option<&'a Finding> {
        self.inner.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl core::iter::FusedIterator for FindingIter<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_starts_with_the_code() {
        assert_eq!(
            Finding::HeaderSizeInvalid { size: 28 }.to_string(),
            "HEADER_SIZE_INVALID: stated header size 28 is below 32"
        );
        assert_eq!(
            Finding::TrailerAlignMismatch {
                stated: MaxAlign::A32,
                found: MaxAlign::A8,
            }
            .to_string(),
            "TRAILER_ALIGN_MISMATCH: trailer for alignment 8, bootloader with 32"
        );
        assert_eq!(
            Finding::SwapInterrupted(SwapType::Test).to_string(),
            "SWAP_INTERRUPTED: a test swap was started and not finished"
        );
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
        assert!(Severity::Low > Severity::Info);
    }

    #[test]
    fn list_counts_what_does_not_fit() {
        let mut list = FindingList::new();
        assert!(list.is_empty());
        assert_eq!(list.max_severity(), None);
        for _ in 0..MAX_FINDINGS {
            list.push(Finding::NoImage);
        }
        list.push_if(false, Finding::Unsigned);
        assert_eq!(list.dropped(), 0);
        list.push(Finding::Unsigned);
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.iter().count(), MAX_FINDINGS);
        assert_eq!(list.dropped(), 1);
        assert_eq!(list.max_severity(), Some(Severity::Info));
    }
}
