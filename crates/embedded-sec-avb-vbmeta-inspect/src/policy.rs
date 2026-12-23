//! What the caller knows and the image cannot show.

use core::fmt;

/// What the structure is used for. The bytes do not tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImageRole {
    /// The main vbmeta: normally the partition `vbmeta`, sometimes the footer of `boot`. Its flags
    /// count, and its key must be known to the bootloader.
    TopLevel,
    /// A structure that a chain descriptor of the main vbmeta names. Also a structure that is
    /// loaded without a vbmeta partition, for example for recovery.
    Chained,
    /// A structure behind a footer that no chain descriptor names. libavb does not read it. Only
    /// the copy of its descriptors in a signed vbmeta counts, so judge that one as well.
    Embedded,
}

/// Who checks a partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CheckedBy {
    /// The bootloader, before the start: needs a hash or a chain descriptor.
    Bootloader,
    /// The operating system with dm-verity: needs a hashtree or a chain descriptor.
    OperatingSystem,
}

/// A partition that a descriptor must cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ExpectedPartition<'p> {
    name: &'p str,
    checked_by: CheckedBy,
}

impl<'p> ExpectedPartition<'p> {
    /// `name` without slot suffix, for example `boot`, not `boot_a`.
    #[must_use]
    pub const fn new(name: &'p str, checked_by: CheckedBy) -> Self {
        Self { name, checked_by }
    }

    /// The name.
    #[must_use]
    pub const fn name(&self) -> &'p str {
        self.name
    }

    /// Who checks the partition.
    #[must_use]
    pub const fn checked_by(&self) -> CheckedBy {
        self.checked_by
    }
}

/// Role of the structure and what the caller expects of it. What is not stated gives an Info
/// finding.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Policy<'p> {
    role: ImageRole,
    minimum_rollback_index: Option<u64>,
    expected_key: Option<&'p [u8]>,
    expected_partitions: &'p [ExpectedPartition<'p>],
}

impl<'p> Policy<'p> {
    /// Only the role.
    #[must_use]
    pub const fn new(role: ImageRole) -> Self {
        Self {
            role,
            minimum_rollback_index: None,
            expected_key: None,
            expected_partitions: &[],
        }
    }

    /// Lowest rollback index that is accepted, for example the one of the last release. Not used
    /// for [`ImageRole::Embedded`].
    #[must_use]
    pub const fn with_minimum_rollback_index(mut self, index: u64) -> Self {
        self.minimum_rollback_index = Some(index);
        self
    }

    /// Public key in the AVB format, as `avbtool extract_public_key` writes it: for the top level
    /// the key in the bootloader, for a chained structure the key in the chain descriptor. Not used
    /// for [`ImageRole::Embedded`].
    #[must_use]
    pub const fn with_expected_key(mut self, key: &'p [u8]) -> Self {
        self.expected_key = Some(key);
        self
    }

    /// Partitions that must be covered. An empty list counts as not stated.
    #[must_use]
    pub const fn with_expected_partitions(
        mut self,
        partitions: &'p [ExpectedPartition<'p>],
    ) -> Self {
        self.expected_partitions = partitions;
        self
    }

    pub(crate) const fn role(&self) -> ImageRole {
        self.role
    }

    pub(crate) const fn minimum_rollback_index(&self) -> Option<u64> {
        self.minimum_rollback_index
    }

    pub(crate) const fn expected_key(&self) -> Option<&'p [u8]> {
        self.expected_key
    }

    pub(crate) const fn expected_partitions(&self) -> &'p [ExpectedPartition<'p>] {
        self.expected_partitions
    }
}

impl fmt::Debug for Policy<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("role", &self.role)
            .field("minimum_rollback_index", &self.minimum_rollback_index)
            .field("expected_key_len", &self.expected_key.map(<[u8]>::len))
            .field("expected_partitions", &self.expected_partitions)
            .finish()
    }
}
