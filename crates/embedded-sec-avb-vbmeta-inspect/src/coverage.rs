//! Questions about one partition.

use crate::assess::MAX_DESCRIPTORS;
use crate::descriptor::Descriptor;
use crate::image::VbmetaImage;

/// Descriptors that name a partition.
#[derive(Clone, Copy, Default)]
pub(crate) struct Named {
    pub(crate) hash: usize,
    pub(crate) hashtree: usize,
    pub(crate) chain: usize,
    /// A descriptor that names the partition may have been missed.
    pub(crate) incomplete: bool,
}

pub(crate) fn find(image: &VbmetaImage<'_>, partition: &[u8]) -> Named {
    let mut named = Named::default();
    for (index, item) in image.descriptors().enumerate() {
        if index >= MAX_DESCRIPTORS {
            named.incomplete = true;
            break;
        }
        let descriptor = match item {
            Ok(located) => located.descriptor,
            Err(error) => {
                named.incomplete |= error.may_hide_partition();
                continue;
            }
        };
        if !descriptor.partition_name().is_some_and(|name| name.as_bytes() == partition) {
            continue;
        }
        let count = match descriptor {
            Descriptor::Hash(_) => &mut named.hash,
            Descriptor::Hashtree(_) => &mut named.hashtree,
            Descriptor::ChainPartition(_) => &mut named.chain,
            Descriptor::Property(_) | Descriptor::KernelCmdline(_) | Descriptor::Unknown(_) => {
                continue;
            }
        };
        *count = count.saturating_add(1);
    }
    named
}

/// Which descriptor covers a partition.
///
/// This tells what the image states. Whether a device checks the partition also depends on the
/// flags of the top-level vbmeta, on the lock state and on the bootloader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Coverage {
    /// One hash descriptor.
    Hash,
    /// One hashtree descriptor.
    Hashtree,
    /// One chain descriptor. The vbmeta of the partition decides about the rest.
    Chain,
    /// More than one descriptor.
    Several,
    /// No descriptor names the partition.
    Missing,
    /// No readable descriptor names it, but some could not be read.
    Unknown,
}

/// Looks for descriptors that name `partition`, without slot suffix and case-sensitive.
#[must_use]
pub fn coverage(image: &VbmetaImage<'_>, partition: &str) -> Coverage {
    let named = find(image, partition.as_bytes());
    match (named.hash, named.hashtree, named.chain) {
        (0, 0, 0) if named.incomplete => Coverage::Unknown,
        (0, 0, 0) => Coverage::Missing,
        (1, 0, 0) => Coverage::Hash,
        (0, 1, 0) => Coverage::Hashtree,
        (0, 0, 1) => Coverage::Chain,
        _ => Coverage::Several,
    }
}

/// Result of [`compare_digest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestComparison {
    /// Every hash descriptor of the partition holds this digest.
    Match,
    /// At least one hash descriptor holds another digest of the same length.
    Mismatch,
    /// At least one hash descriptor holds a digest of another length, so probably of another
    /// algorithm.
    LengthDiffers,
    /// At least one hash descriptor holds no digest, because the device stores it.
    NotStored,
    /// No hash descriptor names the partition. It can still have a hashtree or chain descriptor.
    NoDescriptor,
    /// Some descriptors could not be read, and what could be read does not contradict.
    Unknown,
}

/// Compares the hash descriptors of `partition` with a digest that the caller computed.
///
/// The digest must be over the salt of the descriptor followed by the first `image_size` bytes of
/// the partition, with the algorithm of the descriptor: see [`crate::HashDescriptor`]. The
/// comparison is not constant-time; none of this is secret.
///
/// [`DigestComparison::Match`] says that partition and descriptor belong together. It does not say
/// that the descriptor is authentic: no signature is verified.
#[must_use]
pub fn compare_digest(
    image: &VbmetaImage<'_>,
    partition: &str,
    digest: &[u8],
) -> DigestComparison {
    let mut matches = false;
    let mut not_stored = false;
    let mut length_differs = false;
    let named = find(image, partition.as_bytes());
    for located in image.descriptors().take(MAX_DESCRIPTORS).flatten() {
        let Descriptor::Hash(descriptor) = located.descriptor else {
            continue;
        };
        if descriptor.partition_name().as_bytes() != partition.as_bytes() {
            continue;
        }
        let stored = descriptor.digest();
        if stored.is_empty() {
            not_stored = true;
        } else if stored.len() != digest.len() {
            length_differs = true;
        } else if stored == digest {
            matches = true;
        } else {
            return DigestComparison::Mismatch;
        }
    }
    if length_differs {
        DigestComparison::LengthDiffers
    } else if named.incomplete {
        DigestComparison::Unknown
    } else if not_stored {
        DigestComparison::NotStored
    } else if matches {
        DigestComparison::Match
    } else {
        DigestComparison::NoDescriptor
    }
}
