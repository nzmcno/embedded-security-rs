//! The vbmeta structure: header, authentication block, auxiliary block.

use core::fmt;

use crate::algorithm::Algorithm;
use crate::bytes::{be32, be64, first_nonzero, is_blank, len64, range};
use crate::descriptor::Descriptors;
use crate::error::{Error, Field};
use crate::footer::{parse_footer, Footer};

/// Length of the header in bytes.
pub const HEADER_LEN: usize = 256;

/// The same as a number of the format.
const HEADER_LEN_64: u64 = 256;

/// Largest vbmeta structure that libavb loads, in bytes.
pub const MAX_VBMETA_LEN: u64 = 64 * 1024;

/// Offsets of header fields, for findings.
pub(crate) mod at {
    pub(crate) const REQUIRED_MINOR: usize = 8;
    pub(crate) const AUTH_SIZE: usize = 12;
    pub(crate) const AUX_SIZE: usize = 20;
    pub(crate) const ALGORITHM: usize = 28;
    pub(crate) const HASH_SIZE: usize = 40;
    pub(crate) const SIGNATURE_SIZE: usize = 56;
    pub(crate) const PUBLIC_KEY_SIZE: usize = 72;
    pub(crate) const ROLLBACK_INDEX: usize = 112;
    pub(crate) const FLAGS: usize = 120;
    pub(crate) const ROLLBACK_LOCATION: usize = 124;
    pub(crate) const RELEASE_STRING: usize = 128;
    pub(crate) const RESERVED: usize = 176;
}

/// Offset and size as the header states them.
#[derive(Clone, Copy)]
struct Extent {
    offset: u64,
    size: u64,
}

impl Extent {
    fn read(header: &[u8], at: usize) -> Option<Self> {
        Some(Self { offset: be64(header, at)?, size: be64(header, at.checked_add(8)?)? })
    }

    fn of(self, block: &[u8], field: Field) -> Result<Part<'_>, Error> {
        let outside = Error::FieldOutsideBlock(field);
        let bytes = range(block, self.offset, self.size).ok_or(outside)?;
        let start = usize::try_from(self.offset).map_err(|_| outside)?;
        Ok(Part { start, bytes })
    }
}

/// Part of a block, with its offset in the block.
#[derive(Clone, Copy)]
struct Part<'a> {
    start: usize,
    bytes: &'a [u8],
}

impl Part<'_> {
    fn contains(&self, position: usize) -> bool {
        position.checked_sub(self.start).is_some_and(|inner| inner < self.bytes.len())
    }
}

/// What is known about the footer.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FooterState {
    /// The input was not read as a partition.
    NotStated,
    /// Read as a partition, no footer found.
    Missing,
    Found(Footer),
}

/// Fields of the header that are plain numbers.
#[derive(Clone, Copy)]
struct Numbers {
    required_minor: u32,
    algorithm: Algorithm,
    rollback_index: u64,
    flags: u32,
    rollback_index_location: u32,
}

/// A vbmeta structure. It borrows the input.
///
/// **Nothing is verified.** A signature and a key are parts of the structure and prove nothing.
///
/// `Debug` prints numbers and lengths, no text and no key.
#[derive(Clone, Copy)]
pub struct VbmetaImage<'a> {
    header: &'a [u8; HEADER_LEN],
    numbers: Numbers,
    auth: &'a [u8],
    aux: &'a [u8],
    trailing: &'a [u8],
    hash: Part<'a>,
    signature: Part<'a>,
    public_key: Part<'a>,
    metadata: Part<'a>,
    descriptors: Part<'a>,
    footer: FooterState,
}

/// Reads a vbmeta structure that starts at the first byte of `input`, for example the image of the
/// partition `vbmeta`. Bytes behind it are allowed.
///
/// # Errors
///
/// See [`Error`]. After an error nothing was judged.
pub fn parse_vbmeta(input: &[u8]) -> Result<VbmetaImage<'_>, Error> {
    let too_short = |needed| Error::InputTooShort { needed, actual: len64(input) };
    let Some(header) = input.first_chunk::<HEADER_LEN>() else {
        return Err(too_short(HEADER_LEN_64));
    };
    if !header.starts_with(b"AVB0") {
        return Err(if is_blank(header) { Error::Erased } else { Error::NoVbmeta });
    }
    let major = be32(header, 4).ok_or(too_short(HEADER_LEN_64))?;
    if major != 1 {
        return Err(Error::UnsupportedVersion { major });
    }
    let fields = HeaderFields::read(header).ok_or(too_short(HEADER_LEN_64))?;

    let aux_start = HEADER_LEN_64.checked_add(fields.auth_size).ok_or(Error::SizeOverflow)?;
    let end = aux_start.checked_add(fields.aux_size).ok_or(Error::SizeOverflow)?;
    let auth = range(input, HEADER_LEN_64, fields.auth_size).ok_or(too_short(end))?;
    let aux = range(input, aux_start, fields.aux_size).ok_or(too_short(end))?;
    let trailing = usize::try_from(end).ok().and_then(|end| input.get(end..)).unwrap_or(&[]);

    // An empty metadata field may state any offset, as in libavb.
    let metadata = if fields.metadata.size == 0 {
        Part { start: 0, bytes: &[] }
    } else {
        fields.metadata.of(aux, Field::PublicKeyMetadata)?
    };
    Ok(VbmetaImage {
        header,
        numbers: fields.numbers,
        auth,
        aux,
        trailing,
        hash: fields.hash.of(auth, Field::Hash)?,
        signature: fields.signature.of(auth, Field::Signature)?,
        public_key: fields.public_key.of(aux, Field::PublicKey)?,
        metadata,
        descriptors: fields.descriptors.of(aux, Field::Descriptors)?,
        footer: FooterState::NotStated,
    })
}

/// Reads a whole partition image: through the footer in its last 64 bytes, or without a footer at
/// offset 0. The missing footer is then reported as a finding.
///
/// libavb never uses a footer for partitions whose name starts with `vbmeta`; use [`parse_vbmeta`]
/// for them. Offsets in findings count from the start of the structure, not of the partition; add
/// [`Footer::vbmeta_offset`].
///
/// # Errors
///
/// See [`Error`]. A footer that is there and cannot be used is an error; libavb would look at
/// offset 0 instead.
pub fn parse_partition(input: &[u8]) -> Result<VbmetaImage<'_>, Error> {
    match parse_footer(input, len64(input)) {
        Ok(footer) => {
            let bytes = range(input, footer.vbmeta_offset(), footer.vbmeta_size())
                .ok_or(Error::FooterRange)?;
            Ok(parse_vbmeta(bytes)?.with_footer(footer))
        }
        Err(Error::NoFooter) => {
            let image = parse_vbmeta(input)?;
            Ok(VbmetaImage { footer: FooterState::Missing, ..image })
        }
        Err(error) => Err(error),
    }
}

struct HeaderFields {
    numbers: Numbers,
    auth_size: u64,
    aux_size: u64,
    hash: Extent,
    signature: Extent,
    public_key: Extent,
    metadata: Extent,
    descriptors: Extent,
}

impl HeaderFields {
    fn read(header: &[u8]) -> Option<Self> {
        Some(Self {
            numbers: Numbers {
                required_minor: be32(header, at::REQUIRED_MINOR)?,
                algorithm: Algorithm::from_raw(be32(header, at::ALGORITHM)?),
                rollback_index: be64(header, at::ROLLBACK_INDEX)?,
                flags: be32(header, at::FLAGS)?,
                rollback_index_location: be32(header, at::ROLLBACK_LOCATION)?,
            },
            auth_size: be64(header, at::AUTH_SIZE)?,
            aux_size: be64(header, at::AUX_SIZE)?,
            hash: Extent::read(header, 32)?,
            signature: Extent::read(header, 48)?,
            public_key: Extent::read(header, 64)?,
            metadata: Extent::read(header, 80)?,
            descriptors: Extent::read(header, 96)?,
        })
    }
}

impl<'a> VbmetaImage<'a> {
    /// Adds the footer that led to this structure, so that [`crate::assess()`] judges it too.
    #[must_use]
    pub const fn with_footer(mut self, footer: Footer) -> Self {
        self.footer = FooterState::Found(footer);
        self
    }

    /// The footer, if the structure was found through one.
    #[must_use]
    pub const fn footer(&self) -> Option<&Footer> {
        match &self.footer {
            FooterState::Found(footer) => Some(footer),
            FooterState::NotStated | FooterState::Missing => None,
        }
    }

    pub(crate) const fn footer_state(&self) -> FooterState {
        self.footer
    }

    /// Minor version of libavb that the image requires. The major version is always 1.
    #[must_use]
    pub const fn required_minor(&self) -> u32 {
        self.numbers.required_minor
    }

    /// Algorithm that the header names.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.numbers.algorithm
    }

    /// Rollback index. A device refuses an index below the one it has stored.
    #[must_use]
    pub const fn rollback_index(&self) -> u64 {
        self.numbers.rollback_index
    }

    /// Place in which the device stores the index. Used only for a top-level vbmeta.
    #[must_use]
    pub const fn rollback_index_location(&self) -> u32 {
        self.numbers.rollback_index_location
    }

    /// Flags: 1 switches off the hashtree, 2 all verification. They count only in the top-level
    /// vbmeta.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.numbers.flags
    }

    /// Stored hash. It is not covered by the signature.
    #[must_use]
    pub const fn hash(&self) -> &'a [u8] {
        self.hash.bytes
    }

    /// Stored signature. **Not verified.**
    #[must_use]
    pub const fn signature(&self) -> &'a [u8] {
        self.signature.bytes
    }

    /// Public key in the AVB format, empty if there is none. That the image names it does not
    /// mean that a device trusts it.
    #[must_use]
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key.bytes
    }

    /// Public key metadata. Not decoded.
    #[must_use]
    pub const fn public_key_metadata(&self) -> &'a [u8] {
        self.metadata.bytes
    }

    /// Release string up to the first NUL, normally the version of avbtool. Text from the image.
    #[must_use]
    pub fn release_string(&self) -> &'a [u8] {
        let header: &'a [u8] = self.header;
        let field = header.get(at::RELEASE_STRING..at::RESERVED).unwrap_or(&[]);
        field.split(|b| *b == 0).next().unwrap_or(field)
    }

    /// The two parts that the hash and the signature cover: header and auxiliary block. The
    /// authentication block between them is not covered.
    #[must_use]
    pub const fn signed_parts(&self) -> (&'a [u8], &'a [u8]) {
        (self.header, self.aux)
    }

    /// The descriptors in the order of the image.
    #[must_use]
    pub fn descriptors(&self) -> Descriptors<'a> {
        Descriptors::new(self.descriptors.bytes, self.aux_offset(self.descriptors))
    }

    /// Length of the structure in bytes, without bytes behind it.
    #[must_use]
    pub const fn struct_len(&self) -> usize {
        HEADER_LEN.saturating_add(self.auth.len()).saturating_add(self.aux.len())
    }

    /// Offset of the public key in the structure.
    pub(crate) fn public_key_offset(&self) -> usize {
        self.aux_offset(self.public_key)
    }

    pub(crate) fn signature_offset(&self) -> usize {
        HEADER_LEN.saturating_add(self.signature.start)
    }

    pub(crate) fn hash_offset(&self) -> usize {
        HEADER_LEN.saturating_add(self.hash.start)
    }

    fn aux_offset(&self, part: Part<'_>) -> usize {
        HEADER_LEN.saturating_add(self.auth.len()).saturating_add(part.start)
    }

    pub(crate) const fn block_sizes(&self) -> (usize, usize) {
        (self.auth.len(), self.aux.len())
    }

    /// Whether the release string ends with NUL, as libavb demands.
    pub(crate) fn release_string_ends(&self) -> bool {
        self.header.get(at::RESERVED - 1) == Some(&0)
    }

    /// Offset of the first reserved byte in the header that is not 0.
    pub(crate) fn reserved_nonzero(&self) -> Option<usize> {
        first_nonzero(self.header, at::RESERVED, HEADER_LEN)
    }

    /// Offset of the first byte other than 0 in a block that belongs to no field.
    pub(crate) fn unused_nonzero(&self) -> Option<usize> {
        let auth = first_unused(self.auth, &[self.hash, self.signature]);
        let aux = first_unused(self.aux, &[self.descriptors, self.public_key, self.metadata]);
        match (auth, aux) {
            (Some(position), _) => Some(HEADER_LEN.saturating_add(position)),
            (None, Some(position)) => {
                Some(HEADER_LEN.saturating_add(self.auth.len()).saturating_add(position))
            }
            (None, None) => None,
        }
    }

    /// Offset of the first byte behind the structure that is neither 0x00 nor 0xFF.
    pub(crate) fn trailing_data(&self) -> Option<usize> {
        let position = self.trailing.iter().position(|b| *b != 0 && *b != 0xFF)?;
        Some(self.struct_len().saturating_add(position))
    }
}

fn first_unused(block: &[u8], parts: &[Part<'_>]) -> Option<usize> {
    block
        .iter()
        .enumerate()
        .find(|(position, byte)| **byte != 0 && !parts.iter().any(|part| part.contains(*position)))
        .map(|(position, _)| position)
}

impl fmt::Debug for VbmetaImage<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VbmetaImage")
            .field("required_minor", &self.numbers.required_minor)
            .field("algorithm", &self.numbers.algorithm)
            .field("rollback_index", &self.numbers.rollback_index)
            .field("rollback_index_location", &self.numbers.rollback_index_location)
            .field("flags", &self.numbers.flags)
            .field("signature_len", &self.signature.bytes.len())
            .field("public_key_len", &self.public_key.bytes.len())
            .field("descriptors_len", &self.descriptors.bytes.len())
            .field("struct_len", &self.struct_len())
            .field("footer", &self.footer())
            .finish_non_exhaustive()
    }
}
