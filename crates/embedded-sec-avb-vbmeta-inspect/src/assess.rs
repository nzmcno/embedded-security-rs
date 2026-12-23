//! The judgement: a structure, a policy, a report.

use crate::algorithm::{Algorithm, HashName};
use crate::bytes::is_blank;
use crate::cmdline;
use crate::coverage;
use crate::descriptor::{
    ChainPartitionDescriptor, Descriptor, DescriptorError, DescriptorErrorKind, DescriptorKind,
    HashDescriptor, HashtreeDescriptor, KernelCmdlineDescriptor, CHECK_AT_MOST_ONCE, DO_NOT_USE_AB,
};
use crate::finding::{Finding, Place, Report, Severity};
use crate::image::{at, FooterState, VbmetaImage, MAX_VBMETA_LEN};
use crate::key::{check_test_key, key_problem, TestKeyCheck};
use crate::name::PartitionName;
use crate::policy::{CheckedBy, ImageRole, Policy};

/// Number of descriptors that are judged. More give [`Finding::DescriptorsLimit`].
pub const MAX_DESCRIPTORS: usize = 256;

/// Newest minor version of libavb known here.
const KNOWN_MINOR: u32 = 4;

/// Number of places for rollback indexes in libavb.
const ROLLBACK_LOCATIONS: u32 = 32;

/// Flags of the header: hashtree disabled, verification disabled.
const HASHTREE_DISABLED: u32 = 1;
const VERIFICATION_DISABLED: u32 = 2;

/// Judges a vbmeta structure.
///
/// If there is a signature that would count, the report holds [`Finding::SignatureNotVerified`]. A
/// report without High findings is not an approval; the README lists what is not looked at.
#[must_use]
pub fn assess(image: &VbmetaImage<'_>, policy: &Policy<'_>) -> Report {
    let mut report = Report::new();
    judge_structure(image, &mut report);
    judge_footer(image, &mut report);
    judge_flags(image, policy.role(), &mut report);
    if policy.role() == ImageRole::Embedded {
        report.add(Finding::EmbeddedNotRead, Place::Structure);
    } else {
        judge_signature(image, policy, &mut report);
        judge_rollback(image, policy, &mut report);
    }
    Walk::new(image, policy.role(), &mut report).run();
    judge_partitions(image, policy, &mut report);
    report
}

fn judge_structure(image: &VbmetaImage<'_>, report: &mut Report) {
    let (auth, aux) = image.block_sizes();
    if auth % 64 != 0 {
        report.add(Finding::BlockAlignment, Place::Offset(at::AUTH_SIZE));
    }
    if aux % 64 != 0 {
        report.add(Finding::BlockAlignment, Place::Offset(at::AUX_SIZE));
    }
    if u64::try_from(image.struct_len()).map_or(true, |len| len > MAX_VBMETA_LEN) {
        report.add(Finding::TooLarge, Place::Structure);
    }
    if !image.release_string_ends() {
        report.add(Finding::ReleaseString, Place::Offset(at::RELEASE_STRING));
    }
    if image.required_minor() > KNOWN_MINOR {
        report.add(Finding::VersionNewer, Place::Offset(at::REQUIRED_MINOR));
    }
    if let Some(offset) = image.reserved_nonzero() {
        report.add(Finding::ReservedNonzero, Place::Offset(offset));
    }
    if let Some(offset) = image.unused_nonzero() {
        report.add(Finding::UnusedBytes, Place::Offset(offset));
    }
    if let Some(offset) = image.trailing_data() {
        report.add(Finding::TrailingBytes, Place::Offset(offset));
    }
}

fn judge_footer(image: &VbmetaImage<'_>, report: &mut Report) {
    match image.footer_state() {
        FooterState::NotStated => {}
        FooterState::Missing => report.add(Finding::FooterMissing, Place::Structure),
        FooterState::Found(footer) => {
            if footer.original_image_size() > footer.vbmeta_offset() {
                report.add(Finding::FooterGeometry, Place::Footer(12));
            }
            if let Some(offset) = footer.reserved_nonzero() {
                report.add(Finding::ReservedNonzero, Place::Footer(offset));
            }
        }
    }
}

fn judge_flags(image: &VbmetaImage<'_>, role: ImageRole, report: &mut Report) {
    let flags = image.flags();
    let place = Place::Offset(at::FLAGS);
    if flags == 0 {
        return;
    }
    match role {
        ImageRole::Chained => report.add(Finding::FlagsInChained, place),
        ImageRole::Embedded => report.add(Finding::FlagsIgnored, place),
        ImageRole::TopLevel => {
            if flags & HASHTREE_DISABLED != 0 {
                report.add(Finding::HashtreeDisabled, place);
            }
            if flags & VERIFICATION_DISABLED != 0 {
                report.add(Finding::VerificationDisabled, place);
            }
            if flags & !(HASHTREE_DISABLED | VERIFICATION_DISABLED) != 0 {
                report.add(Finding::FlagsUnknown, place);
            }
        }
    }
}

fn judge_signature(image: &VbmetaImage<'_>, policy: &Policy<'_>, report: &mut Report) {
    let algorithm = image.algorithm();
    let algorithm_place = Place::Offset(at::ALGORITHM);
    let Some(lengths) = algorithm.lengths() else {
        report.add(Finding::AlgorithmUnknown, algorithm_place);
        return;
    };
    match algorithm {
        Algorithm::None => {
            report.add(Finding::AlgorithmNone, algorithm_place);
            return;
        }
        Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
            report.add(Finding::AlgorithmMlDsa, algorithm_place);
        }
        _ => {}
    }

    if image.hash().len() != lengths.hash {
        report.add(Finding::HashLength, Place::Offset(at::HASH_SIZE));
    } else if lengths.hash != 0 {
        match stored_hash_matches(image) {
            Some(true) => {}
            Some(false) => {
                report.add(Finding::HashMismatch, Place::Offset(image.hash_offset()));
            }
            None => report.add(Finding::HashNotChecked, Place::Offset(image.hash_offset())),
        }
    }

    let signature = image.signature();
    if signature.len() != lengths.signature {
        report.add(Finding::SignatureLength, Place::Offset(at::SIGNATURE_SIZE));
    }
    if is_blank(signature) {
        report.add(Finding::SignatureBlank, Place::Offset(image.signature_offset()));
    }
    if !signature.is_empty() {
        report.add(Finding::SignatureNotVerified, Place::Offset(image.signature_offset()));
    }

    let key = image.public_key();
    let key_place = if key.is_empty() {
        Place::Offset(at::PUBLIC_KEY_SIZE)
    } else {
        Place::Offset(image.public_key_offset())
    };
    judge_key(key, Some(lengths.public_key), key_place, report);
    match policy.expected_key() {
        None => report.add(Finding::KeyNotCompared, key_place),
        // An empty key is already reported as missing.
        Some(expected) if !key.is_empty() && expected != key => {
            report.add(Finding::KeyUnexpected, key_place);
        }
        Some(_) => {}
    }
}

/// `None` if it was not compared.
#[cfg(feature = "sha2")]
fn stored_hash_matches(image: &VbmetaImage<'_>) -> Option<bool> {
    use sha2::{Digest, Sha256, Sha512};
    let (header, aux) = image.signed_parts();
    match image.hash().len() {
        32 => {
            let hash = Sha256::new().chain_update(header).chain_update(aux).finalize();
            Some(hash.as_slice() == image.hash())
        }
        64 => {
            let hash = Sha512::new().chain_update(header).chain_update(aux).finalize();
            Some(hash.as_slice() == image.hash())
        }
        _ => None,
    }
}

#[cfg(not(feature = "sha2"))]
fn stored_hash_matches(_image: &VbmetaImage<'_>) -> Option<bool> {
    None
}

fn judge_key(key: &[u8], expected_len: Option<usize>, place: Place, report: &mut Report) {
    if let Some(problem) = key_problem(key, expected_len) {
        report.add(problem, place);
    }
    if key.is_empty() {
        return;
    }
    match check_test_key(key) {
        TestKeyCheck::NotChecked => report.add(Finding::TestKeyNotChecked, place),
        #[cfg(feature = "sha2")]
        TestKeyCheck::Published => report.add(Finding::TestKey, place),
        #[cfg(feature = "sha2")]
        TestKeyCheck::NotInTable => {}
    }
}

fn judge_rollback(image: &VbmetaImage<'_>, policy: &Policy<'_>, report: &mut Report) {
    let index = image.rollback_index();
    let place = Place::Offset(at::ROLLBACK_INDEX);
    if index == 0 {
        report.add(Finding::RollbackZero, place);
    }
    if index > u64::from(u32::MAX) {
        report.add(Finding::RollbackVeryHigh, place);
    }
    match policy.minimum_rollback_index() {
        None => report.add(Finding::RollbackNotCompared, place),
        Some(minimum) if index < minimum => report.add(Finding::RollbackBelowMinimum, place),
        Some(_) => {}
    }
    let location = image.rollback_index_location();
    let place = Place::Offset(at::ROLLBACK_LOCATION);
    if policy.role() == ImageRole::TopLevel {
        if location >= ROLLBACK_LOCATIONS {
            report.add(Finding::RollbackLocationRange, place);
        }
    } else if location != 0 {
        report.add(Finding::RollbackLocationIgnored, place);
    }
}

/// The way through the descriptors.
struct Walk<'i, 'a, 'r> {
    image: &'i VbmetaImage<'a>,
    role: ImageRole,
    report: &'r mut Report,
    /// Lowest minor version that has all features used so far.
    needed_minor: u32,
    /// Rollback index locations in use, one bit each.
    locations: u32,
    covers: bool,
}

impl<'i, 'a, 'r> Walk<'i, 'a, 'r> {
    fn new(image: &'i VbmetaImage<'a>, role: ImageRole, report: &'r mut Report) -> Self {
        let needed_minor = match image.algorithm() {
            Algorithm::MlDsa65 | Algorithm::MlDsa87 => 4,
            _ if image.rollback_index_location() != 0 => 2,
            _ => 0,
        };
        let locations = match role {
            ImageRole::TopLevel => location_bit(image.rollback_index_location()),
            ImageRole::Chained | ImageRole::Embedded => 0,
        };
        Self { image, role, report, needed_minor, locations, covers: false }
    }

    fn run(mut self) {
        for (index, item) in self.image.descriptors().enumerate() {
            let offset = match &item {
                Ok(located) => located.offset,
                Err(error) => error.offset(),
            };
            if index >= MAX_DESCRIPTORS {
                self.add(Finding::DescriptorsLimit, offset);
                break;
            }
            match item {
                Ok(located) => self.descriptor(located.descriptor, index, offset),
                Err(error) => self.damage(error),
            }
        }
        if !self.covers {
            self.report.add(Finding::NothingCovered, Place::Structure);
        }
        if self.image.required_minor() < self.needed_minor {
            self.add(Finding::VersionUnderstated, at::REQUIRED_MINOR);
        }
    }

    fn add(&mut self, finding: Finding, offset: usize) {
        self.report.add(finding, Place::Offset(offset));
    }

    fn needs(&mut self, minor: u32) {
        self.needed_minor = self.needed_minor.max(minor);
    }

    fn damage(&mut self, error: DescriptorError) {
        let finding = match error.kind() {
            DescriptorErrorKind::List => Finding::DescriptorsDamaged,
            DescriptorErrorKind::Contents(DescriptorKind::Property) => Finding::PropertyMalformed,
            DescriptorErrorKind::Contents(_) => Finding::DescriptorMalformed,
        };
        self.add(finding, error.offset());
    }

    fn descriptor(&mut self, descriptor: Descriptor<'_>, index: usize, offset: usize) {
        if let Some(inner) = descriptor.reserved_nonzero() {
            self.add(Finding::ReservedNonzero, offset.saturating_add(inner));
        }
        if let Some(name) = descriptor.partition_name() {
            self.covers = true;
            self.partition_name(name, index, offset);
        }
        match descriptor {
            Descriptor::Property(property) => {
                if !property.is_terminated() {
                    self.add(Finding::PropertyTerminator, offset);
                }
            }
            Descriptor::Hashtree(hashtree) => self.hashtree(&hashtree, offset),
            Descriptor::Hash(hash) => self.hash(&hash, offset),
            Descriptor::KernelCmdline(text) => self.cmdline(&text, offset),
            Descriptor::ChainPartition(chain) => self.chain(&chain, offset),
            Descriptor::Unknown(_) => self.add(Finding::DescriptorUnknown, offset),
        }
    }

    fn partition_name(&mut self, name: PartitionName<'_>, index: usize, offset: usize) {
        if !name.is_usable() {
            self.add(Finding::NameInvalid, offset);
            return;
        }
        let repeated = self
            .image
            .descriptors()
            .take(index)
            .flatten()
            .any(|earlier| earlier.descriptor.partition_name() == Some(name));
        if repeated {
            self.add(Finding::PartitionTwice, offset);
        }
    }

    /// Flags of hash, hashtree and chain descriptors.
    fn flags(&mut self, flags: u32, known: u32, name: PartitionName<'_>, offset: usize) {
        if flags & !known != 0 {
            self.add(Finding::FlagsUnknown, offset);
        }
        if flags & DO_NOT_USE_AB != 0 {
            self.add(Finding::DoNotUseAb, offset);
        } else if name.has_slot_suffix() {
            self.add(Finding::NameSlotSuffix, offset);
        }
    }

    fn hash(&mut self, hash: &HashDescriptor<'_>, offset: usize) {
        self.flags(hash.flags(), DO_NOT_USE_AB, hash.partition_name(), offset);
        if hash.flags() & DO_NOT_USE_AB != 0 {
            self.needs(1);
        }
        if hash.image_size() == 0 {
            self.add(Finding::CoversNothing, offset);
        }
        if !matches!(hash.hash_name(), HashName::Sha256 | HashName::Sha512) {
            self.add(Finding::HashAlgorithm, offset);
        }
        self.digest(hash.hash_name(), hash.digest(), hash.salt(), hash.flags(), offset);
    }

    fn hashtree(&mut self, hashtree: &HashtreeDescriptor<'_>, offset: usize) {
        let known = DO_NOT_USE_AB | CHECK_AT_MOST_ONCE;
        self.flags(hashtree.flags(), known, hashtree.partition_name(), offset);
        if hashtree.flags() & known != 0 {
            self.needs(1);
        }
        if hashtree.flags() & CHECK_AT_MOST_ONCE != 0 {
            self.add(Finding::HashtreeCheckOnce, offset);
        }
        if hashtree.image_size() == 0 {
            self.add(Finding::CoversNothing, offset);
        }
        // A single data block needs no tree: its hash is the root digest.
        if hashtree.tree_size() == 0
            && hashtree.image_size() > u64::from(hashtree.data_block_size())
        {
            self.add(Finding::HashtreeNotStored, offset);
        }
        if hashtree.dm_verity_version() == 0 {
            self.add(Finding::HashtreeVersion, offset);
        }
        if !geometry_fits(hashtree) {
            self.add(Finding::HashtreeGeometry, offset);
        }
        match hashtree.hash_name() {
            HashName::Sha1 => self.add(Finding::HashtreeSha1, offset),
            HashName::Sha256 | HashName::Sha512 => {}
            HashName::Unknown => self.add(Finding::HashtreeAlgorithm, offset),
            // libavb knows only the three names above when it looks up a persistent digest.
            _ if hashtree.root_digest().is_empty() => {
                self.add(Finding::HashtreeAlgorithm, offset);
            }
            _ => {}
        }
        self.digest(
            hashtree.hash_name(),
            hashtree.root_digest(),
            hashtree.salt(),
            hashtree.flags(),
            offset,
        );
    }

    fn digest(&mut self, name: HashName, digest: &[u8], salt: &[u8], flags: u32, offset: usize) {
        if digest.is_empty() {
            self.needs(1);
            self.add(Finding::PersistentDigest, offset);
            if flags & DO_NOT_USE_AB == 0 {
                self.add(Finding::PersistentWithAb, offset);
            }
            return;
        }
        if name.digest_len().is_some_and(|len| len != digest.len()) {
            self.add(Finding::DigestLength, offset);
        }
        if is_blank(digest) {
            self.add(Finding::DigestBlank, offset);
        }
        if salt.iter().all(|b| *b == 0) {
            self.add(Finding::SaltMissing, offset);
        }
    }

    fn cmdline(&mut self, cmdline: &KernelCmdlineDescriptor<'_>, offset: usize) {
        if cmdline.flags() & !(1 | 2) != 0 {
            self.add(Finding::FlagsUnknown, offset);
        }
        if core::str::from_utf8(cmdline.text()).is_err() {
            self.add(Finding::CmdlineEncoding, offset);
        }
        if cmdline.text().contains(&0) {
            self.add(Finding::CmdlineNul, offset);
        }
        // The flags that count are those of the top level. Without them the text is taken as used.
        let used = match self.role {
            ImageRole::TopLevel => cmdline.applies(self.image.flags()),
            ImageRole::Chained | ImageRole::Embedded => true,
        };
        let start = offset.saturating_add(KernelCmdlineDescriptor::TEXT);
        cmdline::judge(cmdline.text(), |finding, inner| {
            let finding = if used || finding.severity() < Severity::Medium {
                finding
            } else {
                Finding::CmdlineInactive
            };
            self.add(finding, start.saturating_add(inner));
        });
    }

    fn chain(&mut self, chain: &ChainPartitionDescriptor<'_>, offset: usize) {
        self.flags(chain.flags(), DO_NOT_USE_AB, chain.partition_name(), offset);
        if chain.flags() & DO_NOT_USE_AB != 0 {
            self.needs(3);
        }
        self.add(Finding::ChainNotFollowed, offset);
        if self.role == ImageRole::Chained {
            self.add(Finding::ChainNotTopLevel, offset);
        }
        let location = chain.rollback_index_location();
        let bit = location_bit(location);
        if location == 0 || bit == 0 {
            self.add(Finding::RollbackLocationRange, offset);
        } else if self.locations & bit != 0 {
            self.add(Finding::RollbackLocationShared, offset);
        }
        self.locations |= bit;
        let key_place = Place::Offset(offset.saturating_add(chain.key_offset()));
        judge_key(chain.public_key(), None, key_place, self.report);
    }
}

/// 0 for a location that libavb does not have.
fn location_bit(location: u32) -> u32 {
    1_u32.checked_shl(location).unwrap_or(0)
}

/// Whether dm-verity can use version, block sizes and offsets.
fn geometry_fits(hashtree: &HashtreeDescriptor<'_>) -> bool {
    let is_block_size = |size: u32| size >= 512 && size.is_power_of_two();
    if hashtree.dm_verity_version() > 1
        || !is_block_size(hashtree.data_block_size())
        || !is_block_size(hashtree.hash_block_size())
    {
        return false;
    }
    let data_block = u64::from(hashtree.data_block_size());
    let hash_block = u64::from(hashtree.hash_block_size());
    let data_fits = hashtree.image_size() % data_block == 0;
    let tree_fits = hashtree.tree_size() == 0
        || (hashtree.tree_offset() % hash_block == 0
            && hashtree.tree_size() % hash_block == 0
            && hashtree.tree_offset() >= hashtree.image_size()
            && hashtree.tree_offset().checked_add(hashtree.tree_size()).is_some());
    data_fits && tree_fits
}

fn judge_partitions(image: &VbmetaImage<'_>, policy: &Policy<'_>, report: &mut Report) {
    if policy.expected_partitions().is_empty() {
        report.add(Finding::PartitionsNotCompared, Place::Structure);
    }
    for (index, expected) in policy.expected_partitions().iter().enumerate() {
        let named = coverage::find(image, expected.name().as_bytes());
        let by_kind = match expected.checked_by() {
            CheckedBy::Bootloader => named.hash > 0,
            CheckedBy::OperatingSystem => named.hashtree > 0,
        };
        // In a chained structure a chain descriptor covers nothing: libavb rejects it.
        let by_chain = named.chain > 0 && policy.role() != ImageRole::Chained;
        if by_kind || by_chain {
            continue;
        }
        let finding = if named.hash == 0 && named.hashtree == 0 && named.chain == 0 {
            Finding::PartitionNotCovered
        } else {
            Finding::PartitionWrongKind
        };
        report.add(finding, Place::Expected(index));
    }
}
