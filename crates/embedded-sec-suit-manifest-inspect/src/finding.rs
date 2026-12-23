//! Typed findings with stable codes.

use core::fmt;

use crate::cbor::Tally;
use crate::digest::NotCheckedReason;
use crate::names::{Algorithm, DigestAlgorithm, Section};
use crate::sets::{CommandSet, ComponentSet};

/// Severity of a finding. This crate's own judgement, not a standard's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Something to know; not a defect.
    Info,
    /// Deviation or weakness with little direct effect.
    Low,
    /// A processor is likely to refuse the manifest, or a check is weaker than
    /// it looks.
    Medium,
    /// Do not publish as it is.
    High,
}

/// The part a digest finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DigestSubject {
    /// The manifest, digest in the authentication wrapper.
    Manifest,
    /// A severed section, digest in the manifest.
    Section(Section),
}

impl fmt::Display for DigestSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Manifest => f.write_str("manifest"),
            Self::Section(section) => write!(f, "{section}"),
        }
    }
}

macro_rules! findings {
    ($($variant:ident $(($($type:ty),+))? = $code:literal, $severity:ident, $text:literal;)+) => {
        /// One observation. Carries offsets, counts, component indices and
        /// algorithm numbers, never text or identifiers from the input. The
        /// offset in a [`Tally`] is the one that was read first.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Finding {
            $(#[doc = $text] $variant $(($($type),+))?,)+
        }

        impl Finding {
            /// Every code, in the order of the variants.
            pub const CODES: &'static [&'static str] = &[$($code),+];

            /// Stable code.
            #[must_use]
            pub const fn code(&self) -> &'static str {
                match self {
                    $(Self::$variant { .. } => $code,)+
                }
            }

            /// Short description in lower case.
            #[must_use]
            pub const fn description(&self) -> &'static str {
                match self {
                    $(Self::$variant { .. } => $text,)+
                }
            }

            const fn table_severity(&self) -> Severity {
                match self {
                    $(Self::$variant { .. } => Severity::$severity,)+
                }
            }
        }
    };
}

findings! {
    Untagged = "SUIT-UNTAGGED", Low, "envelope without tag 107";
    TrailingBytes(Tally) = "SUIT-TRAILING-BYTES", Medium, "bytes after the end of an item";
    DuplicateKey(Tally) = "SUIT-DUPLICATE-KEY", High, "map key occurs twice, the first value was used here";
    KeyOrder(Tally) = "SUIT-KEY-ORDER", Medium, "map keys are not in canonical order";
    NonShortest(Tally) = "SUIT-NON-SHORTEST", Low, "cbor head longer than necessary";
    IndefiniteLength(Tally) = "SUIT-INDEFINITE-LENGTH", Low, "array or map of indefinite length";
    AuthAfterManifest = "SUIT-AUTH-AFTER-MANIFEST", Medium, "authentication wrapper placed after the manifest";
    UnknownEnvelopeKey(Tally) = "SUIT-UNKNOWN-ENVELOPE-KEY", Medium, "unknown key in the envelope";
    ManifestMissing = "SUIT-MANIFEST-MISSING", High, "envelope without manifest";
    AuthMissing = "SUIT-AUTH-MISSING", High, "no authentication wrapper";
    AuthNoBlock = "SUIT-AUTH-NO-BLOCK", High, "authentication wrapper has a digest but no signature or mac";
    AuthNoKnownBlock = "SUIT-AUTH-NO-KNOWN-BLOCK", High, "no authentication block has a known cose tag, nothing recognisable signs the manifest";
    AuthLength(u8) = "SUIT-AUTH-LENGTH", High, "signature or mac is empty or its length does not fit the algorithm";
    AuthMacOnly = "SUIT-AUTH-MAC-ONLY", Medium, "authenticated by mac only, every holder of the key can create manifests";
    AuthBlockUnknown(u8) = "SUIT-AUTH-BLOCK-UNKNOWN", Medium, "authentication block without a known cose tag";
    AuthPayloadAttached(Tally) = "SUIT-AUTH-PAYLOAD-ATTACHED", Medium, "cose payload is not nil";
    AuthCriticalHeader(u8) = "SUIT-AUTH-CRITICAL-HEADER", Low, "cose crit header, verifiers must know the listed labels";
    AuthNoKeyId(u8) = "SUIT-AUTH-NO-KEY-ID", Info, "no key identifier in the cose headers";
    AlgorithmMissing(u8) = "SUIT-ALGORITHM-MISSING", High, "no algorithm in the cose headers";
    AlgorithmUnprotected(u8) = "SUIT-ALGORITHM-UNPROTECTED", Medium, "algorithm in the unprotected cose header";
    AlgorithmNotInteger(u8) = "SUIT-ALGORITHM-NOT-INTEGER", Medium, "algorithm is not an integer, it was not judged";
    AlgorithmUnknown(Algorithm) = "SUIT-ALGORITHM-UNKNOWN", Medium, "signature or mac algorithm is not known here";
    AlgorithmMismatch(Algorithm) = "SUIT-ALGORITHM-MISMATCH", Medium, "mac algorithm in a signature or the reverse";
    AlgorithmWeak(Algorithm) = "SUIT-ALGORITHM-WEAK", High, "signature algorithm built on sha-1";
    AlgorithmDeprecated(Algorithm) = "SUIT-ALGORITHM-DEPRECATED", Low, "algorithm identifier is deprecated in the iana registry";
    AlgorithmNotRecommended(Algorithm) = "SUIT-ALGORITHM-NOT-RECOMMENDED", Low, "algorithm is not recommended in the iana registry";
    DigestAlgorithmUnknown(DigestSubject, DigestAlgorithm) = "SUIT-DIGEST-ALGORITHM-UNKNOWN", Medium, "digest algorithm is not one the draft names";
    DigestLength(DigestSubject) = "SUIT-DIGEST-LENGTH", High, "digest length does not fit its algorithm";
    DigestMismatch(DigestSubject) = "SUIT-DIGEST-MISMATCH", High, "digest does not match the content";
    DigestNotChecked(DigestSubject, NotCheckedReason) = "SUIT-DIGEST-NOT-CHECKED", Info, "digest was not compared with the content";
    ImageDigestAlgorithmUnknown(Tally) = "SUIT-IMAGE-DIGEST-ALGORITHM-UNKNOWN", Medium, "image digest algorithm is not one the draft names";
    MemberUnauthenticated(Section) = "SUIT-MEMBER-UNAUTHENTICATED", Medium, "envelope member without a digest in the manifest";
    MemberAbsent(Section) = "SUIT-MEMBER-ABSENT", Medium, "severed member is not in the envelope";
    VersionMissing = "SUIT-VERSION-MISSING", High, "manifest without version";
    SequenceNumberMissing = "SUIT-SEQUENCE-NUMBER-MISSING", High, "manifest without sequence number";
    SequenceNumberZero = "SUIT-SEQUENCE-NUMBER-ZERO", Low, "sequence number is 0, no older manifest can be refused";
    SequenceNumberLow(u64) = "SUIT-SEQUENCE-NUMBER-LOW", High, "sequence number is below the expected minimum";
    CommonMissing = "SUIT-COMMON-MISSING", High, "manifest without common part";
    NoComponents = "SUIT-NO-COMPONENTS", Medium, "no components listed";
    UnknownManifestKey(Tally) = "SUIT-UNKNOWN-MANIFEST-KEY", Medium, "unknown key in the manifest, for example from an older draft";
    NoValidate = "SUIT-NO-VALIDATE", Low, "no validate sequence, or no integrity check in it";
    Dependencies(u8) = "SUIT-DEPENDENCIES", Info, "dependencies are declared, their manifests were not inspected";
    VendorCheckMissing = "SUIT-VENDOR-CHECK-MISSING", Medium, "no vendor identifier condition";
    ClassCheckMissing = "SUIT-CLASS-CHECK-MISSING", Medium, "no class identifier condition";
    VendorCheckPartial = "SUIT-VENDOR-CHECK-PARTIAL", Low, "vendor identifier condition only outside the shared sequence or on some paths";
    ClassCheckPartial = "SUIT-CLASS-CHECK-PARTIAL", Low, "class identifier condition only outside the shared sequence or on some paths";
    ImageDigestMissing(ComponentSet) = "SUIT-IMAGE-DIGEST-MISSING", Medium, "no image digest for these components";
    ImageSizeMissing(ComponentSet) = "SUIT-IMAGE-SIZE-MISSING", Low, "no image size for these components";
    ComponentFactsUnknown(ComponentSet) = "SUIT-COMPONENT-FACTS-UNKNOWN", Info, "image digest or size of these components cannot be told";
    FetchUnchecked(ComponentSet) = "SUIT-FETCH-UNCHECKED", High, "fetched into these components without an integrity check afterwards and before use";
    FetchCheckUnknown(ComponentSet) = "SUIT-FETCH-CHECK-UNKNOWN", Medium, "integrity check after a fetch cannot be told, an empty set means unknown components";
    InvokeUnverified(Tally) = "SUIT-INVOKE-UNVERIFIED", Medium, "invoke without an integrity check before it in validate, load or invoke";
    ComponentIndexRange(Tally) = "SUIT-COMPONENT-INDEX-RANGE", Medium, "component index beyond the component list";
    ComponentIndexMissing(Tally) = "SUIT-COMPONENT-INDEX-MISSING", Medium, "sequence does not begin with set-component-index although there are several components";
    UnknownCommand(Tally) = "SUIT-UNKNOWN-COMMAND", Medium, "unknown command";
    CustomCommand(Tally) = "SUIT-CUSTOM-COMMAND", Low, "application-specific command, its effect is not known here";
    SharedCommand(Tally) = "SUIT-SHARED-COMMAND", Medium, "command or custom parameter not allowed in the shared sequence";
    ForbiddenCommand(CommandSet) = "SUIT-FORBIDDEN-COMMAND", High, "command forbidden by the caller's policy";
    BadArgument(Tally) = "SUIT-BAD-ARGUMENT", Medium, "command argument has the wrong form";
    BadParameter(Tally) = "SUIT-BAD-PARAMETER", Medium, "parameter value has the wrong form";
    UnknownParameter(Tally) = "SUIT-UNKNOWN-PARAMETER", Medium, "unknown parameter";
    CustomParameter(Tally) = "SUIT-CUSTOM-PARAMETER", Low, "application-specific parameter";
    ParameterNotSet(Tally) = "SUIT-PARAMETER-NOT-SET", Medium, "command needs a parameter that no earlier command sets";
    SoftFailure(Tally) = "SUIT-SOFT-FAILURE", Low, "failed conditions do not stop a run-sequence";
    SoftFailureOutside(Tally) = "SUIT-SOFT-FAILURE-OUTSIDE", Medium, "soft failure set outside try-each and run-sequence";
}

impl Finding {
    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            // A recipient does not need these two; severing them is normal.
            Self::MemberAbsent(Section::Text | Section::Coswid) => Severity::Info,
            // No draft defines an extension, so a processor can refuse it or
            // ignore it. The other reasons are limits of this crate.
            Self::DigestNotChecked(_, NotCheckedReason::Extensions) => Severity::Medium,
            _ => self.table_severity(),
        }
    }
}

fn tally(f: &mut fmt::Formatter<'_>, tally: &Tally) -> fmt::Result {
    match tally.first_offset() {
        Some(offset) => write!(f, " ({}x, first at offset {offset})", tally.count()),
        None => Ok(()),
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.description())?;
        match self {
            Self::TrailingBytes(t)
            | Self::DuplicateKey(t)
            | Self::KeyOrder(t)
            | Self::NonShortest(t)
            | Self::IndefiniteLength(t)
            | Self::UnknownEnvelopeKey(t)
            | Self::AuthPayloadAttached(t)
            | Self::ImageDigestAlgorithmUnknown(t)
            | Self::UnknownManifestKey(t)
            | Self::InvokeUnverified(t)
            | Self::ComponentIndexRange(t)
            | Self::ComponentIndexMissing(t)
            | Self::UnknownCommand(t)
            | Self::CustomCommand(t)
            | Self::SharedCommand(t)
            | Self::BadArgument(t)
            | Self::BadParameter(t)
            | Self::UnknownParameter(t)
            | Self::CustomParameter(t)
            | Self::ParameterNotSet(t)
            | Self::SoftFailure(t)
            | Self::SoftFailureOutside(t) => tally(f, t),
            Self::AuthBlockUnknown(count)
            | Self::AuthLength(count)
            | Self::AuthCriticalHeader(count)
            | Self::AuthNoKeyId(count)
            | Self::AlgorithmMissing(count)
            | Self::AlgorithmUnprotected(count)
            | Self::AlgorithmNotInteger(count) => write!(f, " ({count}x)"),
            Self::AlgorithmUnknown(a)
            | Self::AlgorithmMismatch(a)
            | Self::AlgorithmWeak(a)
            | Self::AlgorithmDeprecated(a)
            | Self::AlgorithmNotRecommended(a) => write!(f, " [{a}]"),
            Self::DigestAlgorithmUnknown(subject, algorithm) => {
                write!(f, " [{subject}: {algorithm}]")
            }
            Self::DigestLength(subject) | Self::DigestMismatch(subject) => {
                write!(f, " [{subject}]")
            }
            Self::DigestNotChecked(subject, reason) => write!(f, " [{subject}: {reason:?}]"),
            Self::MemberUnauthenticated(section) | Self::MemberAbsent(section) => {
                write!(f, " [{section}]")
            }
            Self::SequenceNumberLow(minimum) => write!(f, " [minimum {minimum}]"),
            Self::Dependencies(count) => write!(f, " ({count}x)"),
            Self::ImageDigestMissing(set)
            | Self::ImageSizeMissing(set)
            | Self::ComponentFactsUnknown(set)
            | Self::FetchUnchecked(set)
            | Self::FetchCheckUnknown(set) => write!(f, " {set:?}"),
            Self::ForbiddenCommand(set) => write!(f, " {set:?}"),
            Self::Untagged
            | Self::AuthAfterManifest
            | Self::ManifestMissing
            | Self::AuthMissing
            | Self::AuthNoBlock
            | Self::AuthNoKnownBlock
            | Self::AuthMacOnly
            | Self::VersionMissing
            | Self::SequenceNumberMissing
            | Self::SequenceNumberZero
            | Self::CommonMissing
            | Self::NoComponents
            | Self::NoValidate
            | Self::VendorCheckMissing
            | Self::ClassCheckMissing
            | Self::VendorCheckPartial
            | Self::ClassCheckPartial => Ok(()),
        }
    }
}

/// Capacity of [`Findings`]. There are 65 kinds. 54 of them occur at most once.
/// The five about one algorithm occur at most twice for each of 8 signatures
/// and MACs, the four about digests at most twice for each of 7 subjects, the
/// two about members at most once for each of 6 sections:
/// 54 + 16 + 14 + 6 = 90.
pub const MAX_FINDINGS: usize = 91;

/// Findings in a list of fixed capacity.
#[derive(Clone)]
pub struct Findings {
    items: [Option<Finding>; MAX_FINDINGS],
    len: usize,
}

impl Findings {
    pub(crate) const fn new() -> Self {
        Self { items: [None; MAX_FINDINGS], len: 0 }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len = self.len.saturating_add(1);
        }
    }

    pub(crate) fn push_if(&mut self, condition: bool, finding: Finding) {
        if condition {
            self.push(finding);
        }
    }

    /// Findings by part: encoding, authentication, manifest, commands.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> {
        self.items.iter().flatten()
    }

    /// Number of findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// No finding. This does not mean that the manifest is authentic: no
    /// signature was verified.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Highest severity present.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.iter().map(Finding::severity).max()
    }
}

impl fmt::Debug for Findings {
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
    fn codes_are_unique_and_described_in_lower_case() {
        let mut codes: Vec<&str> = Finding::CODES.to_vec();
        assert_eq!(codes.len(), 65);
        assert!(codes.iter().all(|code| code.starts_with("SUIT-")));
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), 65);
    }

    #[test]
    fn display_names_the_place() {
        let mut offsets = Tally::default();
        offsets.add(7);
        offsets.add(9);
        assert_eq!(
            Finding::UnknownCommand(offsets).to_string(),
            "SUIT-UNKNOWN-COMMAND: unknown command (2x, first at offset 7)"
        );
        assert_eq!(
            Finding::MemberAbsent(Section::Install).to_string(),
            "SUIT-MEMBER-ABSENT: severed member is not in the envelope [install]"
        );
        assert!(Finding::AlgorithmDeprecated(Algorithm::Es256)
            .to_string()
            .ends_with("[ES256 (-7)]"));
    }

    #[test]
    fn severity_depends_on_the_section_or_reason() {
        assert_eq!(Finding::MemberAbsent(Section::Install).severity(), Severity::Medium);
        assert_eq!(Finding::MemberAbsent(Section::Text).severity(), Severity::Info);
        let not_checked = |reason| Finding::DigestNotChecked(DigestSubject::Manifest, reason);
        assert_eq!(not_checked(NotCheckedReason::Extensions).severity(), Severity::Medium);
        assert_eq!(not_checked(NotCheckedReason::FeatureDisabled).severity(), Severity::Info);
    }

    #[test]
    fn overflow_is_ignored() {
        let mut list = Findings::new();
        assert!(list.is_empty());
        for _ in 0..=MAX_FINDINGS {
            list.push(Finding::NoValidate);
        }
        assert_eq!(list.len(), MAX_FINDINGS);
        assert_eq!(list.highest_severity(), Some(Severity::Low));
    }
}
