//! The list of descriptors in the auxiliary block.

use core::fmt;

use crate::algorithm::HashName;
use crate::bytes::{be32, be64, first_nonzero, take};
use crate::name::PartitionName;

/// Length of tag and length field.
const PREFIX: usize = 16;

/// Flag of hash, hashtree and chain descriptors: the partition has no A/B slots.
pub(crate) const DO_NOT_USE_AB: u32 = 1;
/// Flag of hashtree descriptors: dm-verity checks each block only once.
pub(crate) const CHECK_AT_MOST_ONCE: u32 = 2;

/// Kind of a descriptor with a known tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DescriptorKind {
    /// Tag 0.
    Property,
    /// Tag 1.
    Hashtree,
    /// Tag 2.
    Hash,
    /// Tag 3.
    KernelCmdline,
    /// Tag 4.
    ChainPartition,
}

/// What is wrong with a descriptor that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DescriptorErrorKind {
    /// The length field cannot be right. The list ends here: descriptors behind it cannot be found,
    /// and libavb ignores them without a message.
    List,
    /// The contents do not fit into the descriptor. The list goes on behind it.
    Contents(DescriptorKind),
}

/// A descriptor that cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DescriptorError {
    offset: usize,
    kind: DescriptorErrorKind,
}

impl DescriptorError {
    /// Offset of the descriptor from the start of the vbmeta structure.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.offset
    }

    /// What is wrong.
    #[must_use]
    pub const fn kind(&self) -> DescriptorErrorKind {
        self.kind
    }

    /// Whether the name of a partition may be lost with the descriptor.
    pub(crate) const fn may_hide_partition(&self) -> bool {
        match self.kind {
            DescriptorErrorKind::List => true,
            DescriptorErrorKind::Contents(kind) => match kind {
                DescriptorKind::Hashtree
                | DescriptorKind::Hash
                | DescriptorKind::ChainPartition => true,
                DescriptorKind::Property | DescriptorKind::KernelCmdline => false,
            },
        }
    }
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            DescriptorErrorKind::List => {
                write!(f, "descriptor list damaged at offset {}", self.offset)
            }
            DescriptorErrorKind::Contents(kind) => {
                write!(f, "{kind:?} descriptor at offset {} malformed", self.offset)
            }
        }
    }
}

impl core::error::Error for DescriptorError {}

/// A descriptor and its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Located<'a> {
    /// Offset of the descriptor from the start of the vbmeta structure.
    pub offset: usize,
    /// The descriptor.
    pub descriptor: Descriptor<'a>,
}

/// A descriptor. `Debug` prints numbers and lengths, no text, salt, digest or key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Descriptor<'a> {
    /// A key with a value for the operating system.
    Property(PropertyDescriptor<'a>),
    /// A partition that the operating system checks with dm-verity.
    Hashtree(HashtreeDescriptor<'a>),
    /// A partition that the bootloader checks as a whole.
    Hash(HashDescriptor<'a>),
    /// Text for the kernel command line.
    KernelCmdline(KernelCmdlineDescriptor<'a>),
    /// A partition with a vbmeta structure and a key of its own.
    ChainPartition(ChainPartitionDescriptor<'a>),
    /// A tag that is not known here. libavb ignores it without a message.
    Unknown(UnknownDescriptor<'a>),
}

impl<'a> Descriptor<'a> {
    /// `bytes` is the whole descriptor.
    fn read(bytes: &'a [u8]) -> Result<Self, DescriptorKind> {
        // The caller has checked that tag and length are there.
        let Some(tag) = be64(bytes, 0) else {
            return Ok(Self::Unknown(UnknownDescriptor { bytes }));
        };
        match tag {
            0 => PropertyDescriptor::read(bytes)
                .map(Self::Property)
                .ok_or(DescriptorKind::Property),
            1 => HashtreeDescriptor::read(bytes)
                .map(Self::Hashtree)
                .ok_or(DescriptorKind::Hashtree),
            2 => HashDescriptor::read(bytes).map(Self::Hash).ok_or(DescriptorKind::Hash),
            3 => KernelCmdlineDescriptor::read(bytes)
                .map(Self::KernelCmdline)
                .ok_or(DescriptorKind::KernelCmdline),
            4 => ChainPartitionDescriptor::read(bytes)
                .map(Self::ChainPartition)
                .ok_or(DescriptorKind::ChainPartition),
            _ => Ok(Self::Unknown(UnknownDescriptor { bytes })),
        }
    }

    /// The partition that a hash, hashtree or chain descriptor names.
    #[must_use]
    pub const fn partition_name(&self) -> Option<PartitionName<'a>> {
        match self {
            Self::Hashtree(descriptor) => Some(descriptor.partition_name()),
            Self::Hash(descriptor) => Some(descriptor.partition_name()),
            Self::ChainPartition(descriptor) => Some(descriptor.partition_name()),
            Self::Property(_) | Self::KernelCmdline(_) | Self::Unknown(_) => None,
        }
    }

    /// Offset in the descriptor of the first reserved or padding byte that is not 0.
    pub(crate) fn reserved_nonzero(&self) -> Option<usize> {
        let (bytes, reserved, used) = match self {
            Self::Property(d) => (d.bytes, None, d.used),
            Self::Hashtree(d) => (d.bytes, Some(120), d.used),
            Self::Hash(d) => (d.bytes, Some(72), d.used),
            Self::KernelCmdline(d) => (d.bytes, None, d.used),
            Self::ChainPartition(d) => (d.bytes, Some(32), d.used),
            Self::Unknown(_) => return None,
        };
        reserved
            .and_then(|start: usize| first_nonzero(bytes, start, start.checked_add(60)?))
            .or_else(|| first_nonzero(bytes, used, bytes.len()))
    }
}

/// Property: key and value. **The value can be anything**, also something that must not be logged.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PropertyDescriptor<'a> {
    bytes: &'a [u8],
    used: usize,
    key: &'a [u8],
    value: &'a [u8],
    terminated: bool,
}

impl<'a> PropertyDescriptor<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut used = 32;
        let key = take(bytes, &mut used, be64(bytes, 16)?)?;
        let key_end = take(bytes, &mut used, 1)?;
        let value = take(bytes, &mut used, be64(bytes, 24)?)?;
        let value_end = take(bytes, &mut used, 1)?;
        let terminated = key_end == [0] && value_end == [0];
        Some(Self { bytes, used, key, value, terminated })
    }

    /// The key. Text from the image.
    #[must_use]
    pub const fn key(&self) -> &'a [u8] {
        self.key
    }

    /// The value. Not printed anywhere by this crate.
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    pub(crate) const fn is_terminated(&self) -> bool {
        self.terminated
    }
}

impl fmt::Debug for PropertyDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PropertyDescriptor")
            .field("key_len", &self.key.len())
            .field("value_len", &self.value.len())
            .finish_non_exhaustive()
    }
}

/// Name, salt and digest or key at the end of a descriptor.
fn tail<'a>(
    bytes: &'a [u8],
    fixed: usize,
    lengths: [usize; 3],
) -> Option<([&'a [u8]; 3], usize)> {
    let mut used = fixed;
    let mut parts: [&'a [u8]; 3] = [&[]; 3];
    for (part, at) in parts.iter_mut().zip(lengths) {
        *part = take(bytes, &mut used, u64::from(be32(bytes, at)?))?;
    }
    Some((parts, used))
}

/// Hashtree descriptor: dm-verity checks the partition while it is read. libavb does not check its
/// contents; the operating system does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HashtreeDescriptor<'a> {
    bytes: &'a [u8],
    used: usize,
    dm_verity_version: u32,
    image_size: u64,
    tree_offset: u64,
    tree_size: u64,
    data_block_size: u32,
    hash_block_size: u32,
    hash_name: HashName,
    name: PartitionName<'a>,
    salt: &'a [u8],
    root_digest: &'a [u8],
    flags: u32,
}

impl<'a> HashtreeDescriptor<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let ([name, salt, root_digest], used) = tail(bytes, 180, [104, 108, 112])?;
        Some(Self {
            bytes,
            used,
            dm_verity_version: be32(bytes, 16)?,
            image_size: be64(bytes, 20)?,
            tree_offset: be64(bytes, 28)?,
            tree_size: be64(bytes, 36)?,
            data_block_size: be32(bytes, 44)?,
            hash_block_size: be32(bytes, 48)?,
            hash_name: HashName::from_field(bytes.get(72..104)?),
            name: PartitionName::new(name),
            salt,
            root_digest,
            flags: be32(bytes, 116)?,
        })
    }

    /// Format version of dm-verity: 1 for new devices.
    #[must_use]
    pub const fn dm_verity_version(&self) -> u32 {
        self.dm_verity_version
    }

    /// Number of protected bytes from the start of the partition.
    #[must_use]
    pub const fn image_size(&self) -> u64 {
        self.image_size
    }

    /// Offset of the hash tree in the partition.
    #[must_use]
    pub const fn tree_offset(&self) -> u64 {
        self.tree_offset
    }

    /// Size of the hash tree. 0 if the image was made without it or has only one data block.
    #[must_use]
    pub const fn tree_size(&self) -> u64 {
        self.tree_size
    }

    /// Size of a data block in bytes.
    #[must_use]
    pub const fn data_block_size(&self) -> u32 {
        self.data_block_size
    }

    /// Size of a hash block in bytes.
    #[must_use]
    pub const fn hash_block_size(&self) -> u32 {
        self.hash_block_size
    }

    /// Hash algorithm.
    #[must_use]
    pub const fn hash_name(&self) -> HashName {
        self.hash_name
    }

    /// The partition. Without slot suffix.
    #[must_use]
    pub const fn partition_name(&self) -> PartitionName<'a> {
        self.name
    }

    /// Salt.
    #[must_use]
    pub const fn salt(&self) -> &'a [u8] {
        self.salt
    }

    /// Root digest. Empty for a persistent digest, which the device stores.
    #[must_use]
    pub const fn root_digest(&self) -> &'a [u8] {
        self.root_digest
    }

    /// Flags: 1 do not use A/B, 2 check each block only once.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }
}

impl fmt::Debug for HashtreeDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashtreeDescriptor")
            .field("partition_name", &self.name)
            .field("hash_name", &self.hash_name)
            .field("image_size", &self.image_size)
            .field("tree_offset", &self.tree_offset)
            .field("tree_size", &self.tree_size)
            .field("salt_len", &self.salt.len())
            .field("root_digest_len", &self.root_digest.len())
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// Hash descriptor: the bootloader hashes the salt and then the first `image_size` bytes of the
/// partition, and compares the result with the digest.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HashDescriptor<'a> {
    bytes: &'a [u8],
    used: usize,
    image_size: u64,
    hash_name: HashName,
    name: PartitionName<'a>,
    salt: &'a [u8],
    digest: &'a [u8],
    flags: u32,
}

impl<'a> HashDescriptor<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let ([name, salt, digest], used) = tail(bytes, 132, [56, 60, 64])?;
        Some(Self {
            bytes,
            used,
            image_size: be64(bytes, 16)?,
            hash_name: HashName::from_field(bytes.get(24..56)?),
            name: PartitionName::new(name),
            salt,
            digest,
            flags: be32(bytes, 68)?,
        })
    }

    /// Number of bytes that the digest covers, from the start of the partition.
    #[must_use]
    pub const fn image_size(&self) -> u64 {
        self.image_size
    }

    /// Hash algorithm.
    #[must_use]
    pub const fn hash_name(&self) -> HashName {
        self.hash_name
    }

    /// The partition. Without slot suffix.
    #[must_use]
    pub const fn partition_name(&self) -> PartitionName<'a> {
        self.name
    }

    /// Salt, hashed in front of the partition.
    #[must_use]
    pub const fn salt(&self) -> &'a [u8] {
        self.salt
    }

    /// Digest. Empty for a persistent digest, which the device stores.
    #[must_use]
    pub const fn digest(&self) -> &'a [u8] {
        self.digest
    }

    /// Flags: 1 do not use A/B.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }
}

impl fmt::Debug for HashDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashDescriptor")
            .field("partition_name", &self.name)
            .field("hash_name", &self.hash_name)
            .field("image_size", &self.image_size)
            .field("salt_len", &self.salt.len())
            .field("digest_len", &self.digest.len())
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// Kernel command line descriptor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KernelCmdlineDescriptor<'a> {
    bytes: &'a [u8],
    used: usize,
    flags: u32,
    text: &'a [u8],
}

impl<'a> KernelCmdlineDescriptor<'a> {
    /// Length of the fixed part, so the offset of the text in the descriptor.
    pub(crate) const TEXT: usize = 24;

    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut used = Self::TEXT;
        let text = take(bytes, &mut used, u64::from(be32(bytes, 20)?))?;
        Some(Self { bytes, used, flags: be32(bytes, 16)?, text })
    }

    /// Flags: 1 only if the hashtree is not disabled, 2 only if it is.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    /// The text. Not printed anywhere by this crate; it can hold credentials.
    #[must_use]
    pub const fn text(&self) -> &'a [u8] {
        self.text
    }

    /// Whether libavb uses the text with these flags of the top-level vbmeta.
    pub(crate) const fn applies(&self, top_level_flags: u32) -> bool {
        if top_level_flags & 1 == 0 {
            self.flags & 2 == 0
        } else {
            self.flags & 1 == 0
        }
    }
}

impl fmt::Debug for KernelCmdlineDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelCmdlineDescriptor")
            .field("flags", &self.flags)
            .field("text_len", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// Chain descriptor: the partition has its own vbmeta, signed with the key named here.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ChainPartitionDescriptor<'a> {
    bytes: &'a [u8],
    used: usize,
    rollback_index_location: u32,
    name: PartitionName<'a>,
    public_key: &'a [u8],
    key_offset: usize,
    flags: u32,
}

impl<'a> ChainPartitionDescriptor<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let mut used = 92;
        let name = take(bytes, &mut used, u64::from(be32(bytes, 20)?))?;
        let key_offset = used;
        let public_key = take(bytes, &mut used, u64::from(be32(bytes, 24)?))?;
        Some(Self {
            bytes,
            used,
            rollback_index_location: be32(bytes, 16)?,
            name: PartitionName::new(name),
            public_key,
            key_offset,
            flags: be32(bytes, 28)?,
        })
    }

    /// Place in which the device stores the rollback index of the partition. 1 to 31.
    #[must_use]
    pub const fn rollback_index_location(&self) -> u32 {
        self.rollback_index_location
    }

    /// The partition. Without slot suffix.
    #[must_use]
    pub const fn partition_name(&self) -> PartitionName<'a> {
        self.name
    }

    /// The key that must have signed the vbmeta of the partition, in the AVB format. Pass it to
    /// [`crate::Policy::with_expected_key`] when you judge that vbmeta.
    #[must_use]
    pub const fn public_key(&self) -> &'a [u8] {
        self.public_key
    }

    /// Flags: 1 do not use A/B.
    #[must_use]
    pub const fn flags(&self) -> u32 {
        self.flags
    }

    pub(crate) const fn key_offset(&self) -> usize {
        self.key_offset
    }
}

impl fmt::Debug for ChainPartitionDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainPartitionDescriptor")
            .field("partition_name", &self.name)
            .field("rollback_index_location", &self.rollback_index_location)
            .field("public_key_len", &self.public_key.len())
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// Descriptor with an unknown tag.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnknownDescriptor<'a> {
    bytes: &'a [u8],
}

impl<'a> UnknownDescriptor<'a> {
    /// The whole descriptor, tag and length included.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

impl fmt::Debug for UnknownDescriptor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "UnknownDescriptor({} bytes)", self.bytes.len())
    }
}

/// Iterator over the descriptors.
///
/// Contents that cannot be read give an error, and the list goes on. A wrong length field gives an
/// error too, and then the list ends.
#[derive(Clone)]
pub struct Descriptors<'a> {
    rest: &'a [u8],
    offset: usize,
}

impl<'a> Descriptors<'a> {
    pub(crate) const fn new(rest: &'a [u8], offset: usize) -> Self {
        Self { rest, offset }
    }
}

/// Splits off the first descriptor, under the same conditions as libavb.
fn split_first(list: &[u8]) -> Option<(&[u8], &[u8])> {
    let following = usize::try_from(be64(list, 8)?).ok()?;
    let len = PREFIX.checked_add(following)?;
    if len % 8 != 0 {
        return None;
    }
    list.split_at_checked(len)
}

impl<'a> Iterator for Descriptors<'a> {
    type Item = Result<Located<'a>, DescriptorError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        let offset = self.offset;
        let Some((bytes, rest)) = split_first(self.rest) else {
            self.rest = &[];
            return Some(Err(DescriptorError { offset, kind: DescriptorErrorKind::List }));
        };
        self.rest = rest;
        self.offset = offset.saturating_add(bytes.len());
        Some(match Descriptor::read(bytes) {
            Ok(descriptor) => Ok(Located { offset, descriptor }),
            Err(kind) => {
                Err(DescriptorError { offset, kind: DescriptorErrorKind::Contents(kind) })
            }
        })
    }
}

impl core::iter::FusedIterator for Descriptors<'_> {}

impl fmt::Debug for Descriptors<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Descriptors({} bytes left)", self.rest.len())
    }
}
