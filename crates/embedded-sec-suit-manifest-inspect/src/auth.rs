//! The authentication wrapper (§8.3): one digest and any number of COSE
//! blocks (RFC 9052). Nothing here verifies a signature or a MAC.

use core::fmt;

use crate::cbor::{open, read_map, EncodingNotes, Key, Tally, Value};
use crate::digest::SuitDigest;
use crate::error::{Error, ErrorKind, Part};
use crate::names::{Algorithm, AlgorithmPurpose};

/// Most signatures and MACs in one authentication wrapper.
pub const MAX_AUTHENTICATORS: usize = 8;

/// Kind of a COSE block, from its tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BlockKind {
    /// COSE_Sign1, tag 18.
    Sign1,
    /// COSE_Sign, tag 98.
    Sign,
    /// COSE_Mac0, tag 17.
    Mac0,
    /// COSE_Mac, tag 97.
    Mac,
    /// Another tag. The content was not read.
    Unknown(u64),
    /// No tag. The content was not read.
    Untagged,
}

impl BlockKind {
    /// Signature or MAC.
    #[must_use]
    pub const fn purpose(self) -> AlgorithmPurpose {
        match self {
            Self::Sign1 | Self::Sign => AlgorithmPurpose::Signature,
            Self::Mac0 | Self::Mac => AlgorithmPurpose::Mac,
            Self::Unknown(_) | Self::Untagged => AlgorithmPurpose::Unknown,
        }
    }
}

/// The `alg` header of a signature or MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmHeader {
    /// Not present, or the block was not read.
    Absent,
    /// In the protected header, where RFC 9052 §3.1 expects it.
    Protected(Algorithm),
    /// Only in the unprotected header: anybody can change it.
    Unprotected(Algorithm),
    /// In both headers, which RFC 9052 §3 forbids.
    Both {
        /// Value in the protected header.
        protected: Algorithm,
        /// Value in the unprotected header.
        unprotected: Algorithm,
    },
    /// Present as text, or with a type that is not allowed.
    NotAnInteger,
}

impl AlgorithmHeader {
    /// The algorithm; the protected value if there are two.
    #[must_use]
    pub const fn algorithm(self) -> Option<Algorithm> {
        match self {
            Self::Protected(a) | Self::Unprotected(a) | Self::Both { protected: a, .. } => Some(a),
            Self::Absent | Self::NotAnInteger => None,
        }
    }
}

/// One signature or MAC, or one block that could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Authenticator {
    /// Position of the block in the wrapper, from 0.
    pub block: u16,
    /// Kind of the block.
    pub kind: BlockKind,
    /// The `alg` header.
    pub algorithm: AlgorithmHeader,
    /// A `kid` header is present in one of the two headers.
    pub has_key_id: bool,
    /// A `crit` header is present: a verifier that does not know the listed
    /// labels must refuse the block.
    pub has_critical: bool,
    /// Length of the signature or MAC in bytes, `None` if the block was not
    /// read. The bytes are not verified.
    pub signature_len: Option<usize>,
}

impl Authenticator {
    /// Whether the length can belong to the algorithm, see
    /// [`Algorithm::length_fits`]. `None` if this is not judged; `Some(true)`
    /// does not mean that the signature is valid.
    #[must_use]
    pub const fn length_fits(&self) -> Option<bool> {
        match (self.signature_len, self.algorithm.algorithm()) {
            (None, _) => None,
            (Some(0), _) => Some(false),
            (Some(_), None) => None,
            (Some(len), Some(algorithm)) => algorithm.length_fits(len),
        }
    }
}

/// The authentication wrapper. `Debug` prints lengths instead of bytes.
#[derive(Clone, Copy)]
pub struct Authentication<'a> {
    digest: SuitDigest<'a>,
    signed: &'a [u8],
    blocks: u16,
    entries: [Option<Authenticator>; MAX_AUTHENTICATORS],
    attached: Tally,
}

impl<'a> Authentication<'a> {
    /// The digest of the manifest.
    #[must_use]
    pub const fn digest(&self) -> &SuitDigest<'a> {
        &self.digest
    }

    /// The bytes every block signs: the encoded digest array, which is the
    /// detached COSE payload (§8.3).
    #[must_use]
    pub const fn signed_bytes(&self) -> &'a [u8] {
        self.signed
    }

    /// Number of authentication blocks.
    #[must_use]
    pub const fn block_count(&self) -> u16 {
        self.blocks
    }

    /// Signatures and MACs in order. A COSE_Sign block gives one per
    /// signature, every other block one.
    pub fn authenticators(&self) -> impl Iterator<Item = &Authenticator> {
        self.entries.iter().flatten()
    }

    /// Blocks whose payload field is not nil.
    #[must_use]
    pub const fn attached_payloads(&self) -> Tally {
        self.attached
    }

    /// `content` is the content of the envelope's authentication wrapper.
    pub(crate) fn read(
        content: &'a [u8],
        offset: usize,
        notes: &mut EncodingNotes,
    ) -> Result<Self, Error> {
        let wrapper = open(content, offset, Part::Authentication, notes)?;
        let mut items = wrapper.array().ok_or(wrapper.unexpected("array"))?;
        let first = items.next().ok_or(wrapper.unexpected("digest"))?;
        let digest = first.blob().ok_or(first.unexpected("digest in a byte string"))?;
        let value = open(digest.content, digest.content_offset, Part::Authentication, notes)?;
        let mut this = Self {
            digest: SuitDigest::read(value)?,
            signed: digest.content,
            blocks: 0,
            entries: [None; MAX_AUTHENTICATORS],
            attached: Tally::default(),
        };
        for item in items {
            let blob = item.blob().ok_or(item.unexpected("block in a byte string"))?;
            let block = open(blob.content, blob.content_offset, Part::AuthenticationBlock, notes)?;
            this.read_block(block, notes)?;
            this.blocks = this.blocks.saturating_add(1);
        }
        Ok(this)
    }

    fn push(
        &mut self,
        at: Value<'a>,
        kind: BlockKind,
        headers: Headers,
        signature_len: Option<usize>,
    ) -> Result<(), Error> {
        let entry = Authenticator {
            block: self.blocks,
            kind,
            algorithm: headers.algorithm(),
            has_key_id: headers.key_id,
            has_critical: headers.critical,
            signature_len,
        };
        let slot = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_none())
            .ok_or(at.fail(ErrorKind::AuthenticatorLimit))?;
        *slot = Some(entry);
        Ok(())
    }

    fn read_block(&mut self, block: Value<'a>, notes: &mut EncodingNotes) -> Result<(), Error> {
        let Some((tag, content)) = block.tag() else {
            return self.push(block, BlockKind::Untagged, Headers::default(), None);
        };
        let kind = match tag {
            18 => BlockKind::Sign1,
            98 => BlockKind::Sign,
            17 => BlockKind::Mac0,
            97 => BlockKind::Mac,
            other => {
                return self.push(block, BlockKind::Unknown(other), Headers::default(), None);
            }
        };
        // [protected, unprotected, payload, signature / tag / signatures, ...]
        let mut items = content.array().ok_or(content.unexpected("cose array"))?;
        let mut headers = Headers::default();
        headers.read(&mut items, content, notes)?;
        let payload = items.next().ok_or(content.unexpected("cose payload"))?;
        if !payload.is_null() {
            payload.blob().ok_or(payload.unexpected("nil or byte string"))?;
            self.attached.add(payload.offset());
        }
        let last = items.next().ok_or(content.unexpected("signature or tag"))?;
        if kind != BlockKind::Sign {
            let bytes = last.blob().ok_or(last.unexpected("signature or tag byte string"))?;
            return self.push(block, kind, headers, Some(bytes.content.len()));
        }
        let mut signatures = 0_u16;
        for signature in last.array().ok_or(last.unexpected("array of signatures"))? {
            let mut fields = signature.array().ok_or(signature.unexpected("cose signature"))?;
            // `crit` can be in the body header as well.
            let mut own = Headers { critical: headers.critical, ..Headers::default() };
            own.read(&mut fields, signature, notes)?;
            let bytes = fields.next().ok_or(signature.unexpected("signature"))?;
            let bytes = bytes.blob().ok_or(bytes.unexpected("signature byte string"))?;
            self.push(signature, kind, own, Some(bytes.content.len()))?;
            signatures = signatures.saturating_add(1);
        }
        if signatures == 0 {
            return Err(last.unexpected("at least one signature"));
        }
        Ok(())
    }
}

impl fmt::Debug for Authentication<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Authentication")
            .field("digest", &self.digest)
            .field("signed_len", &self.signed.len())
            .field("blocks", &self.blocks)
            .field("authenticators", &self.entries)
            .field("attached_payloads", &self.attached)
            .finish()
    }
}

/// What this crate reads from a pair of COSE headers.
#[derive(Clone, Copy, Default)]
struct Headers {
    protected: Option<Algorithm>,
    unprotected: Option<Algorithm>,
    not_an_integer: bool,
    key_id: bool,
    critical: bool,
}

impl Headers {
    fn algorithm(&self) -> AlgorithmHeader {
        if self.not_an_integer {
            return AlgorithmHeader::NotAnInteger;
        }
        match (self.protected, self.unprotected) {
            (None, None) => AlgorithmHeader::Absent,
            (Some(a), None) => AlgorithmHeader::Protected(a),
            (None, Some(a)) => AlgorithmHeader::Unprotected(a),
            (Some(protected), Some(unprotected)) => {
                AlgorithmHeader::Both { protected, unprotected }
            }
        }
    }

    /// Reads the first two elements of a COSE structure.
    fn read<'a>(
        &mut self,
        items: &mut impl Iterator<Item = Value<'a>>,
        parent: Value<'a>,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        let protected = items.next().ok_or(parent.unexpected("protected header"))?;
        let blob = protected.blob().ok_or(protected.unexpected("protected header bytes"))?;
        // An empty byte string stands for an empty map (RFC 9052 §3).
        if !blob.content.is_empty() {
            let part = Part::AuthenticationBlock;
            let map = open(blob.content, blob.content_offset, part, notes)?;
            self.protected = self.read_header(map, notes)?;
        }
        let unprotected = items.next().ok_or(parent.unexpected("unprotected header"))?;
        self.unprotected = self.read_header(unprotected, notes)?;
        Ok(())
    }

    fn read_header(
        &mut self,
        header: Value<'_>,
        notes: &mut EncodingNotes,
    ) -> Result<Option<Algorithm>, Error> {
        let map = header.map().ok_or(header.unexpected("cose header map"))?;
        let mut algorithm = None;
        read_map(map, notes, |label, value, _| {
            match label.key() {
                Key::Uint(1) => match value.int() {
                    Some(code) => algorithm = Some(Algorithm::from_code(code)),
                    None => self.not_an_integer = true,
                },
                Key::Uint(2) => self.critical = true,
                Key::Uint(4) => self.key_id = true,
                _ => {}
            }
            Ok(())
        })?;
        Ok(algorithm)
    }
}
