//! Findings with stable codes, and the report that collects them.

use core::fmt;

/// How much a finding matters. This crate's own judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Something the reader must know, not a defect.
    Info,
    /// A deviation with little effect.
    Low,
    /// Weaker than it looks, or it depends on the device.
    Medium,
    /// Verification is absent or can be bypassed, libavb rejects the image, or the report is not
    /// complete.
    High,
}

macro_rules! findings {
    ($($variant:ident, $code:literal, $severity:ident, $text:literal;)+) => {
        /// What can be found. The codes are stable.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Finding {
            $(#[doc = $text] $variant,)+
        }

        impl Finding {
            /// All findings, in the order of a report.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// Stable machine-readable code.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$variant => $code,)+
                }
            }

            /// Severity.
            #[must_use]
            pub const fn severity(self) -> Severity {
                match self {
                    $(Self::$variant => Severity::$severity,)+
                }
            }

            /// Short explanation. Fixed text without anything from the image.
            #[must_use]
            pub const fn text(self) -> &'static str {
                match self {
                    $(Self::$variant => $text,)+
                }
            }
        }
    };
}

findings! {
    AlgorithmNone, "AVB-ALGORITHM-NONE", High,
        "algorithm NONE: not signed, a locked device refuses it";
    AlgorithmUnknown, "AVB-ALGORITHM-UNKNOWN", High,
        "unknown algorithm, signature and key could not be judged";
    HashLength, "AVB-HASH-LENGTH", High,
        "length of the stored hash does not fit the algorithm";
    HashMismatch, "AVB-HASH-MISMATCH", High,
        "stored hash does not match header and auxiliary block, the image was changed or damaged";
    SignatureLength, "AVB-SIGNATURE-LENGTH", High,
        "length of the signature does not fit the algorithm";
    SignatureBlank, "AVB-SIGNATURE-BLANK", High,
        "signature consists only of 0x00 or only of 0xFF";
    KeyMissing, "AVB-KEY-MISSING", High,
        "no public key";
    KeySize, "AVB-KEY-SIZE", High,
        "size of the public key does not fit the algorithm or the format";
    KeyMalformed, "AVB-KEY-MALFORMED", High,
        "public key is not consistent in itself";
    KeyUnexpected, "AVB-KEY-UNEXPECTED", High,
        "public key is not the expected one";
    TestKey, "AVB-TEST-KEY", High,
        "published AVB test key, anyone can sign with it";
    BlockAlignment, "AVB-BLOCK-ALIGNMENT", High,
        "block size is not a multiple of 64, libavb rejects it";
    ReleaseString, "AVB-RELEASE-STRING", High,
        "release string does not end with NUL, libavb rejects it";
    TooLarge, "AVB-TOO-LARGE", High,
        "structure is larger than 64 KiB, libavb does not load it completely";
    HashtreeDisabled, "AVB-FLAG-HASHTREE-DISABLED", High,
        "flag switches off dm-verity for all hashtree partitions";
    VerificationDisabled, "AVB-FLAG-VERIFICATION-DISABLED", High,
        "flag switches off verification, no descriptor is used";
    FlagsInChained, "AVB-FLAGS-IN-CHAINED", High,
        "flags are not 0 in a chained structure, libavb rejects it";
    RollbackBelowMinimum, "AVB-ROLLBACK-BELOW-MINIMUM", High,
        "rollback index is below the expected minimum";
    RollbackLocationRange, "AVB-ROLLBACK-LOCATION-RANGE", High,
        "rollback index location is not allowed, libavb rejects it";
    RollbackLocationShared, "AVB-ROLLBACK-LOCATION-SHARED", High,
        "rollback index location is used twice, one index can block the other partition";
    NothingCovered, "AVB-NOTHING-COVERED", High,
        "no hash, hashtree or chain descriptor, so no partition is checked";
    PartitionNotCovered, "AVB-PARTITION-NOT-COVERED", High,
        "no readable descriptor names an expected partition";
    PartitionWrongKind, "AVB-PARTITION-WRONG-KIND", High,
        "an expected partition has a descriptor, but not one for the stated stage";
    NameInvalid, "AVB-NAME-INVALID", High,
        "partition name is empty, too long, not UTF-8 or has control characters";
    DescriptorsDamaged, "AVB-DESCRIPTORS-DAMAGED", High,
        "descriptor list is damaged, the rest was not read and libavb ignores it";
    DescriptorMalformed, "AVB-DESCRIPTOR-MALFORMED", High,
        "contents do not fit into the descriptor, libavb rejects it";
    DescriptorsLimit, "AVB-DESCRIPTORS-LIMIT", High,
        "too many descriptors, the rest was not judged";
    HashAlgorithm, "AVB-HASH-ALGORITHM", High,
        "hash descriptor without sha256 or sha512, libavb rejects it";
    HashtreeAlgorithm, "AVB-HASHTREE-ALGORITHM", High,
        "hash algorithm of the hashtree is unknown here or not usable";
    HashtreeGeometry, "AVB-HASHTREE-GEOMETRY", High,
        "version, block sizes, offsets or sizes of the hashtree do not fit together";
    DigestLength, "AVB-DIGEST-LENGTH", High,
        "length of the digest does not fit the algorithm";
    DigestBlank, "AVB-DIGEST-BLANK", High,
        "digest consists only of 0x00 or only of 0xFF";
    CoversNothing, "AVB-COVERS-NOTHING", High,
        "descriptor covers 0 bytes of the partition";
    ChainNotTopLevel, "AVB-CHAIN-NOT-TOP-LEVEL", High,
        "chain descriptor in a chained structure, libavb rejects it";
    CmdlineVerityWeak, "AVB-CMDLINE-VERITY-WEAK", High,
        "command line lets the system run with corrupted data";
    CmdlineSelinuxOff, "AVB-CMDLINE-SELINUX-OFF", High,
        "command line makes SELinux permissive or switches it off";
    CmdlineShell, "AVB-CMDLINE-SHELL", High,
        "command line starts a shell as the first process";
    CmdlineEncoding, "AVB-CMDLINE-ENCODING", High,
        "command line is not UTF-8, libavb rejects it";

    AlgorithmMlDsa, "AVB-ALGORITHM-MLDSA", Medium,
        "ML-DSA needs libavb 1.4 with a crypto backend that supports it";
    VersionNewer, "AVB-VERSION-NEWER", Medium,
        "requires a libavb newer than 1.4, unknown to this crate and refused by older bootloaders";
    VersionUnderstated, "AVB-VERSION-UNDERSTATED", Medium,
        "uses a feature that is newer than the libavb version it requires";
    FlagsUnknown, "AVB-FLAGS-UNKNOWN", Medium,
        "flags without a known meaning";
    RollbackZero, "AVB-ROLLBACK-ZERO", Medium,
        "rollback index is 0, so it cannot tell this image from an older one";
    RollbackVeryHigh, "AVB-ROLLBACK-VERY-HIGH", Medium,
        "rollback index is above 4294967295; if stored, a device refuses all lower ones";
    PartitionTwice, "AVB-PARTITION-TWICE", Medium,
        "several descriptors name the same partition";
    NameSlotSuffix, "AVB-NAME-SLOT-SUFFIX", Medium,
        "partition name ends with a slot suffix, to which libavb can add another one";
    DescriptorUnknown, "AVB-DESCRIPTOR-UNKNOWN", Medium,
        "descriptor with an unknown tag, libavb ignores it";
    PropertyMalformed, "AVB-PROPERTY-MALFORMED", Medium,
        "contents do not fit into the property, libavb skips it";
    HashtreeSha1, "AVB-HASHTREE-SHA1", Medium,
        "hashtree with sha1, the default of avbtool";
    HashtreeCheckOnce, "AVB-HASHTREE-CHECK-ONCE", Medium,
        "dm-verity checks each block only once, so later changes are not noticed";
    PersistentDigest, "AVB-PERSISTENT-DIGEST", Medium,
        "digest is not in the image but stored on the device";
    PersistentWithAb, "AVB-PERSISTENT-WITH-AB", Medium,
        "persistent digest without do-not-use-ab, a device with slots refuses it";
    FooterGeometry, "AVB-FOOTER-GEOMETRY", Medium,
        "original image reaches into the vbmeta structure";
    CmdlineCheckOnce, "AVB-CMDLINE-CHECK-ONCE", Medium,
        "command line tells dm-verity to check each block only once";
    CmdlineValueUnclear, "AVB-CMDLINE-VALUE-UNCLEAR", Medium,
        "security parameter on the command line with a value that is not known here";
    CmdlineStateClaim, "AVB-CMDLINE-STATE-CLAIM", Medium,
        "image states a boot state that only the bootloader can know";
    CmdlineNul, "AVB-CMDLINE-NUL", Medium,
        "NUL in the command line, libavb loses the rest";
    CmdlineQuoteOpen, "AVB-CMDLINE-QUOTE-OPEN", Medium,
        "quote on the command line is not closed, so the kernel takes what follows as one value";

    FlagsIgnored, "AVB-FLAGS-IGNORED", Low,
        "flags are not 0 in an embedded structure, where nobody reads them";
    RollbackLocationIgnored, "AVB-ROLLBACK-LOCATION-IGNORED", Low,
        "rollback index location in a chained structure, libavb ignores it";
    ReservedNonzero, "AVB-RESERVED-NONZERO", Low,
        "reserved or padding bytes are not 0";
    UnusedBytes, "AVB-UNUSED-BYTES", Low,
        "a block holds bytes other than 0 that belong to no field";
    TrailingBytes, "AVB-TRAILING-BYTES", Low,
        "data behind the structure, not covered by the signature";
    PropertyTerminator, "AVB-PROPERTY-TERMINATOR", Low,
        "key or value of a property without NUL behind it";
    SaltMissing, "AVB-SALT-MISSING", Low,
        "no salt, or only zeros";
    HashtreeVersion, "AVB-HASHTREE-VERSION", Low,
        "dm-verity version 0, meant for old devices";
    HashtreeNotStored, "AVB-HASHTREE-NOT-STORED", Low,
        "hash tree is not in the image, so something else must create it";
    CmdlineVerityFixed, "AVB-CMDLINE-VERITY-FIXED", Low,
        "command line sets the verity mode, which the bootloader should do";
    CmdlineInactive, "AVB-CMDLINE-INACTIVE", Low,
        "weak parameter in a command line that is not used with the present flags";
    CmdlineInitReplaced, "AVB-CMDLINE-INIT-REPLACED", Low,
        "command line starts another first process than /init";

    SignatureNotVerified, "AVB-SIGNATURE-NOT-VERIFIED", Info,
        "a signature is there; this crate does not verify it";
    HashNotChecked, "AVB-HASH-NOT-CHECKED", Info,
        "stored hash not compared, feature sha2 is off";
    TestKeyNotChecked, "AVB-TEST-KEY-NOT-CHECKED", Info,
        "key not compared with the published test keys";
    KeyNotCompared, "AVB-KEY-NOT-COMPARED", Info,
        "no expected key was stated";
    RollbackNotCompared, "AVB-ROLLBACK-NOT-COMPARED", Info,
        "no minimum rollback index was stated";
    PartitionsNotCompared, "AVB-PARTITIONS-NOT-COMPARED", Info,
        "no expected partitions were stated";
    EmbeddedNotRead, "AVB-EMBEDDED-NOT-READ", Info,
        "libavb does not read this structure; signature, key and rollback index were not judged";
    ChainNotFollowed, "AVB-CHAIN-NOT-FOLLOWED", Info,
        "chained partition, its own vbmeta must be judged separately";
    DoNotUseAb, "AVB-DO-NOT-USE-AB", Info,
        "partition is used without slot suffix";
    FooterMissing, "AVB-FOOTER-MISSING", Info,
        "partition without footer, structure read at offset 0";
    CmdlineInit, "AVB-CMDLINE-INIT", Info,
        "command line names /init as the first process, as Android does";
    CmdlineOther, "AVB-CMDLINE-OTHER", Info,
        "words on the command line that were not judged";
}

/// Where something was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Place {
    /// The structure as a whole.
    Structure,
    /// Offset from the start of the vbmeta structure. For descriptors the start of the descriptor,
    /// for words on a command line the word.
    Offset(usize),
    /// Offset in the footer.
    Footer(usize),
    /// Index in the list of partitions that the caller expects.
    Expected(usize),
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Structure => f.write_str("whole structure"),
            Self::Offset(offset) => write!(f, "offset {offset}"),
            Self::Footer(offset) => write!(f, "footer offset {offset}"),
            Self::Expected(index) => write!(f, "expected partition {index}"),
        }
    }
}

/// A finding with the number of times it occurred and its first place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReportEntry {
    finding: Finding,
    count: u32,
    place: Place,
}

impl ReportEntry {
    /// What was found.
    #[must_use]
    pub const fn finding(&self) -> Finding {
        self.finding
    }

    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        self.finding.code()
    }

    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.finding.severity()
    }

    /// Number of occurrences.
    #[must_use]
    pub const fn count(&self) -> u32 {
        self.count
    }

    /// Place of the first occurrence.
    #[must_use]
    pub const fn place(&self) -> Place {
        self.place
    }
}

impl fmt::Display for ReportEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} ({}", self.code(), self.finding.text(), self.place)?;
        if self.count > 1 {
            write!(f, ", {} times", self.count)?;
        }
        f.write_str(")")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Slot {
    count: u32,
    place: Place,
}

/// All findings of one [`crate::assess()`]. There is a place for every kind, so none is lost.
#[derive(Clone, PartialEq, Eq)]
pub struct Report {
    slots: [Slot; Finding::ALL.len()],
}

impl Report {
    pub(crate) const fn new() -> Self {
        Self { slots: [Slot { count: 0, place: Place::Structure }; Finding::ALL.len()] }
    }

    pub(crate) fn add(&mut self, finding: Finding, place: Place) {
        // `ALL` lists the variants in the order of their discriminants, so the slot exists.
        if let Some(slot) = self.slots.get_mut(finding as usize) {
            if slot.count == 0 {
                slot.place = place;
            }
            slot.count = slot.count.saturating_add(1);
        }
    }

    /// The findings, High first.
    pub fn iter(&self) -> impl Iterator<Item = ReportEntry> + '_ {
        Finding::ALL
            .iter()
            .zip(&self.slots)
            .filter(|(_, slot)| slot.count > 0)
            .map(|(finding, slot)| ReportEntry {
                finding: *finding,
                count: slot.count,
                place: slot.place,
            })
    }

    /// Whether a finding occurred.
    #[must_use]
    pub fn contains(&self, finding: Finding) -> bool {
        self.slots.get(finding as usize).is_some_and(|slot| slot.count > 0)
    }

    /// Highest severity in the report. `None` does not mean that the image is secure.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(|entry| entry.severity()).max()
    }
}

impl fmt::Debug for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn codes_are_unique_and_sorted_by_severity() {
        for (index, finding) in Finding::ALL.iter().enumerate() {
            assert_eq!(*finding as usize, index);
            assert!(finding.code().starts_with("AVB-"));
            assert!(Finding::ALL[index + 1..].iter().all(|other| other.code() != finding.code()));
        }
        let severities: Vec<_> = Finding::ALL.iter().map(|finding| finding.severity()).collect();
        assert!(severities.windows(2).all(|pair| pair[0] >= pair[1]));
        assert_eq!(Finding::ALL.len(), 82);
    }

    #[test]
    fn a_report_counts_and_keeps_the_first_place() {
        let mut report = Report::new();
        assert_eq!(report.highest_severity(), None);
        report.add(Finding::SaltMissing, Place::Offset(300));
        report.add(Finding::SaltMissing, Place::Offset(500));
        report.add(Finding::CmdlineOther, Place::Offset(1));
        let entries: Vec<_> = report.iter().map(|entry| entry.to_string()).collect();
        assert_eq!(
            entries,
            [
                "AVB-SALT-MISSING: no salt, or only zeros (offset 300, 2 times)",
                "AVB-CMDLINE-OTHER: words on the command line that were not judged (offset 1)",
            ]
        );
        assert_eq!(report.highest_severity(), Some(Severity::Low));
        assert!(!report.contains(Finding::KeyMissing));
    }
}
