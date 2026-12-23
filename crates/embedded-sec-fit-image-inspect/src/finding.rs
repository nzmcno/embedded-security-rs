//! Typed findings with stable codes.

use core::fmt;

use crate::text::Name;

/// Ordered severity of a finding. The severities are the judgement of this project, not of a standard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Severity {
    /// Informational; no action implied.
    Info,
    /// Minor weakness, or something unusual.
    Low,
    /// Weakness, contradiction or missing information that deserves a look.
    Medium,
    /// Verified boot is missing, incomplete or can be avoided, or the input cannot be judged.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// One table for variant, code, severity and text, so that they cannot drift apart.
macro_rules! finding_kinds {
    ($($(#[$doc:meta])+ $name:ident, $code:literal, $severity:ident, $text:literal;)+) => {
        /// What was observed. Codes are never reused.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[non_exhaustive]
        pub enum FindingKind {
            $($(#[$doc])+ $name,)+
        }

        impl FindingKind {
            /// Every kind in the order of the codes.
            pub const ALL: &'static [Self] = &[$(Self::$name),+];

            /// Stable code, such as `FITI-030`.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$name => $code,)+
                }
            }

            /// Severity.
            #[must_use]
            pub const fn severity(self) -> Severity {
                match self {
                    $(Self::$name => Severity::$severity,)+
                }
            }

            /// One line of text.
            #[must_use]
            pub const fn description(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)+
                }
            }
        }
    };
}

finding_kinds! {
    /// `FITI-001`: the header states a larger size than the supplied bytes have.
    InputShorterThanTree, "FITI-001", Medium, "input is shorter than the device tree says";
    /// `FITI-002`: the structure block has a defect. Nodes after it were not read. See
    /// [`crate::Tree::defect`].
    StructureDamaged, "FITI-002", High, "structure block damaged, the rest was not read";
    /// `FITI-003`: the structure block goes on after its end token. Nobody reads these bytes.
    TrailingStructureData, "FITI-003", Low, "data after the end of the structure";
    /// `FITI-004`: a property comes after a subnode. The Devicetree Specification forbids it, and libfdt
    /// does not see the property. Other tools may.
    PropertyAfterSubnode, "FITI-004", High, "property after a subnode, invisible to U-Boot";
    /// `FITI-005`: two sibling nodes have the same name. libfdt always finds the first.
    DuplicateNode, "FITI-005", High, "sibling nodes with the same name";
    /// `FITI-006`: sibling nodes differ only in a unit address, such as `kernel` and `kernel@1`. The one
    /// that comes first is found for `kernel` (compare CVE-2021-27138).
    AliasedNode, "FITI-006", High, "sibling nodes that differ only in a unit address";
    /// `FITI-007`: a node name contains `@`. U-Boot since 2021.04 refuses such a FIT if signature support
    /// and the full check are built in.
    UnitAddress, "FITI-007", Medium, "node name with a unit address";
    /// `FITI-008`: a property occurs twice in one node. libfdt always finds the first.
    DuplicateProperty, "FITI-008", High, "property occurs twice in one node";
    /// `FITI-009`: the work budget ran out. Checks are missing, and other findings may be too.
    AnalysisIncomplete, "FITI-009", High, "analysis stopped at its work budget";

    /// `FITI-010`: there is no `/images` node, or it has no subnodes.
    NoImages, "FITI-010", High, "no images";
    /// `FITI-011`: an image has no data, or data of length zero.
    ImageDataMissing, "FITI-011", Medium, "image without data";
    /// `FITI-012`: external data is not completely in the supplied bytes.
    ImageDataOutsideInput, "FITI-012", Medium, "external data outside the supplied bytes";
    /// `FITI-013`: external data starts inside the device tree.
    ImageDataInsideTree, "FITI-013", Medium, "external data starts inside the device tree";
    /// `FITI-014`: more than one data property, one of the wrong length, or no size. Readers can disagree
    /// about which data is meant.
    ImageDataContradictory, "FITI-014", Medium, "contradictory or malformed data properties";
    /// `FITI-015`: the data is outside the tree. Its place and size are never signed; only the image hash
    /// protects it.
    ExternalImageData, "FITI-015", Info, "external image data";
    /// `FITI-016`: no configuration names the image, so no configuration signature can cover it.
    ImageNotReferenced, "FITI-016", Info, "image that no configuration uses";
    /// `FITI-017`: an image has no hash node, so a configuration signature does not reach its data.
    ImageWithoutHash, "FITI-017", High, "image without a hash node";
    /// `FITI-018`: a hash node has no algorithm or value, or a value of the wrong length.
    HashUnusable, "FITI-018", Medium, "hash node without a usable algorithm or value";
    /// `FITI-019`: `uboot-ignore` tells U-Boot not to check the hash.
    HashIgnored, "FITI-019", High, "hash node that U-Boot is told to ignore";
    /// `FITI-020`: the strongest usable hash of an image is a CRC. Anybody can change the data and keep it.
    ChecksumOnly, "FITI-020", High, "image protected by a CRC only";
    /// `FITI-021`: the strongest usable hash of an image is MD5 or SHA-1. A judgement of this project for
    /// image hashes.
    WeakImageHash, "FITI-021", Medium, "strongest image hash is MD5 or SHA-1";
    /// `FITI-022`: an image has no strong hash, but one that this crate does not judge.
    ImageHashNotJudged, "FITI-022", Medium, "image hash algorithm not judged";

    /// `FITI-023`: there is no `/configurations` node, or it has no subnodes.
    NoConfigurations, "FITI-023", Medium, "no configurations";
    /// `FITI-024`: there is no `default`. The board has to choose in another way.
    DefaultMissing, "FITI-024", Low, "no default configuration";
    /// `FITI-025`: `default` names no configuration, or is not terminated.
    DefaultUnresolved, "FITI-025", Medium, "default configuration does not exist";
    /// `FITI-026`: no property of a configuration leads to an image.
    ConfigurationWithoutImages, "FITI-026", Medium, "configuration without an existing image";
    /// `FITI-027`: a configuration names an image that does not exist.
    ReferenceUnresolved, "FITI-027", Medium, "reference to an image that does not exist";
    /// `FITI-028`: a property that names images is empty or not terminated. U-Boot can still use the names in
    /// front of the damage, while the signer and U-Boot since 2026.04 leave the whole list out of the
    /// signature. This crate does not look at the images of such a list.
    ReferenceMalformed, "FITI-028", High, "image reference is not a list of names";
    /// `FITI-029`: a configuration property that this crate does not know leads to no image. By the FIT
    /// specification a verifier has to reject it; U-Boot ignores it.
    UnknownProperty, "FITI-029", Low, "configuration property of unknown meaning";

    /// `FITI-030`: neither an image nor a configuration has a signature value.
    NothingSigned, "FITI-030", High, "nothing is signed";
    /// `FITI-031`: images are signed, but no configuration. Signed parts can be combined at will.
    OnlyImagesSigned, "FITI-031", High, "images are signed, but no configuration";
    /// `FITI-032`: only images are signed, and not all of them.
    ImageUnsigned, "FITI-032", High, "image without a signature";
    /// `FITI-033`: some configurations have a signature value and others have none.
    ConfigurationUnsigned, "FITI-033", High, "configuration without a signature";
    /// `FITI-034`: a signature node has no value: a template that was never signed.
    SignatureWithoutValue, "FITI-034", Medium, "signature node without a value";
    /// `FITI-035`: algorithm or padding of a signature is missing, or not known to this crate.
    SignatureAlgorithmUnknown, "FITI-035", Medium, "signature algorithm or padding missing or unknown";
    /// `FITI-036`: the signature is made over MD5 (RFC 6151), SHA-1 (NIST SP 800-131A Rev. 2) or a CRC.
    WeakSignatureHash, "FITI-036", Medium, "signature over a weak hash";
    /// `FITI-037`: the RSA key is shorter than [`crate::Policy::min_rsa_bits`].
    ShortRsaKey, "FITI-037", Medium, "RSA key shorter than the policy asks for";
    /// `FITI-038`: the value of an RSA signature is not as long as the modulus.
    SignatureLengthWrong, "FITI-038", Medium, "RSA signature value of the wrong length";
    /// `FITI-039`: a configuration signature has no readable `hashed-nodes`, so this crate cannot say
    /// what it covers. U-Boot before 2026.04 refuses it.
    CoverageNotRecorded, "FITI-039", Medium, "signature does not record what it covers";
    /// `FITI-040`: `hashed-nodes` lacks the root node or the configuration itself.
    ConfigurationNotCovered, "FITI-040", High, "signature does not list the root or the configuration";
    /// `FITI-041`: the configuration uses an image that `hashed-nodes` lacks. U-Boot before 2026.04 boots it
    /// unprotected; later versions refuse the configuration.
    ImageNotCovered, "FITI-041", High, "signature does not list an image that is used";
    /// `FITI-042`: like `FITI-041`, for a hash node of the image.
    HashNotCovered, "FITI-042", High, "signature does not list a hash of an image that is used";
    /// `FITI-043`: like `FITI-041`, for the `dm-verity` node. U-Boot covers it since 2026.10.
    VerityNotCovered, "FITI-043", High, "signature does not list a dm-verity node";
    /// `FITI-044`: like `FITI-041`, for a `cipher` node or an OS request (`vbe,`). The FIT specification asks
    /// for OS requests; U-Boot up to 2027.01-rc5 does not cover them.
    SubnodeNotCovered, "FITI-044", Medium, "signature does not list a cipher or OS-request node";
    /// `FITI-045`: `sign-images` exists and lacks a property that names an image. Deprecated by the FIT
    /// specification.
    SignImagesIncomplete, "FITI-045", Low, "sign-images does not name every image property";
    /// `FITI-046`: `hashed-strings` is missing, malformed, does not start at 0, is larger than the strings
    /// block, or ends before the names of the covered properties do.
    HashedStringsUnusable, "FITI-046", Medium, "hashed-strings missing, malformed or too short";

    /// `FITI-047`: no control tree was supplied, so nobody knows whether U-Boot insists on a signature.
    ControlNotSupplied, "FITI-047", Info, "control device tree not supplied, enforcement unknown";
    /// `FITI-048`: the control tree cannot be read. See [`crate::Report::control_error`].
    ControlUnreadable, "FITI-048", High, "control device tree not readable";
    /// `FITI-049`: the control tree is cut off, has a defect, or has a property after a subnode.
    ControlDamaged, "FITI-049", High, "control device tree damaged or incomplete";
    /// `FITI-050`: `/signature` or a key exists twice, also with a unit address, or a property in them
    /// does. U-Boot's lookup by name uses the first.
    ControlAmbiguous, "FITI-050", High, "ambiguous nodes or properties around the keys";
    /// `FITI-051`: the control tree has no `/signature` node, or no key in it. U-Boot then boots without
    /// checking signatures, unless `CONFIG_FIT_REQUIRE_CONFIG_SIGS` is set.
    NoKeys, "FITI-051", High, "no public key in the control device tree";
    /// `FITI-052`: there are keys, but U-Boot insists on none of them. It boots unsigned images.
    NoRequiredKey, "FITI-052", High, "no key is required";
    /// `FITI-053`: keys are required for images only. Signed images can be combined at will.
    OnlyImageKeysRequired, "FITI-053", High, "keys are required for images, not for configurations";
    /// `FITI-054`: `required` is neither `conf` nor `image`. U-Boot ignores the requirement.
    RequiredUnrecognised, "FITI-054", High, "value of required that U-Boot ignores";
    /// `FITI-055`: a key without `required` next to others that have it.
    KeyNotRequired, "FITI-055", Info, "key that is not required";
    /// `FITI-056`: more than one key is required, and `required-mode` accepts any one of them.
    AnyKeyAccepted, "FITI-056", Low, "one of several required keys is enough";
    /// `FITI-057`: `required-mode` is neither `any` nor `all`. U-Boot asks for all.
    RequiredModeUnrecognised, "FITI-057", Low, "required-mode not known to U-Boot";
    /// `FITI-058`: the algorithm of a key is missing or unknown, a part of the key is missing, or
    /// `rsa,num-bits` is not the length that `algo` names.
    KeyUnusable, "FITI-058", Medium, "key incomplete or contradictory";
    /// `FITI-059`: a key is used with a weak hash, or is shorter than the policy asks for.
    WeakKey, "FITI-059", Medium, "key with a weak hash or a short modulus";
    /// `FITI-060`: a signed configuration has no signature with the algorithm of a required key. U-Boot
    /// refuses it for RSA. For ECDSA it does not compare the two texts.
    NoSignatureForKey, "FITI-060", Medium, "no signature with the algorithm of a required key";

    /// `FITI-061`: there are signature values. This crate did not verify them.
    SignaturesNotVerified, "FITI-061", Info, "signatures present, not verified by this tool";
}

/// Most findings one report can have: one for each kind.
pub const MAX_FINDINGS: usize = FindingKind::ALL.len();

/// Which of the two inputs a place is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Input {
    /// The FIT image.
    Fit,
    /// The control device tree.
    Control,
}

/// Where something was observed: a node, and perhaps a name in it.
///
/// `Display` gives `/images/kernel` or `/configurations/conf-1 (ramdisk)`, with escaped names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Place<'a> {
    input: Input,
    path: [Option<Name<'a>>; 3],
    detail: Option<Name<'a>>,
}

impl<'a> Place<'a> {
    /// The root node of `input`.
    pub(crate) const fn root(input: Input) -> Self {
        Self { input, path: [None; 3], detail: None }
    }

    /// The subnode `name` of this node. The third level is the deepest.
    pub(crate) fn node(mut self, name: Name<'a>) -> Self {
        if let Some(slot) = self.path.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(name);
        }
        self
    }

    /// With the name of a property, image or key.
    pub(crate) const fn with(mut self, detail: Name<'a>) -> Self {
        self.detail = Some(detail);
        self
    }

    /// The input.
    #[must_use]
    pub const fn input(&self) -> Input {
        self.input
    }

    /// Names on the path below the root node.
    pub fn path(&self) -> impl Iterator<Item = Name<'a>> + '_ {
        self.path.iter().flatten().copied()
    }

    /// A property, image, node or key that the finding is about, if the path does not say it.
    #[must_use]
    pub const fn detail(&self) -> Option<Name<'a>> {
        self.detail
    }
}

impl fmt::Display for Place<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.input == Input::Control {
            f.write_str("control tree ")?;
        }
        if self.path().next().is_none() {
            f.write_str("/")?;
        }
        for name in self.path() {
            write!(f, "/{name}")?;
        }
        match self.detail {
            Some(detail) => write!(f, " ({detail})"),
            None => Ok(()),
        }
    }
}

/// A finding: the kind, how often it was seen, and where first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding<'a> {
    /// What was observed.
    pub kind: FindingKind,
    /// How often.
    pub count: u32,
    /// The first place.
    pub first: Place<'a>,
}

impl Finding<'_> {
    /// Same as [`FindingKind::severity`].
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} [{}] {}: {}",
            self.kind.code(),
            self.severity(),
            self.kind.description(),
            self.first
        )?;
        if self.count > 1 {
            write!(f, " and {} more", self.count - 1)?;
        }
        Ok(())
    }
}

/// One slot for each kind.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FindingList<'a> {
    slots: [Option<Finding<'a>>; MAX_FINDINGS],
}

impl<'a> FindingList<'a> {
    pub(crate) const fn new() -> Self {
        Self { slots: [None; MAX_FINDINGS] }
    }

    pub(crate) fn add(&mut self, kind: FindingKind, place: Place<'a>) {
        self.add_n(kind, place, 1);
    }

    /// Adds `count` sightings, the first of them at `place`.
    pub(crate) fn add_n(&mut self, kind: FindingKind, place: Place<'a>, count: u32) {
        // The discriminants run from 0 to MAX_FINDINGS - 1, so the slot always exists.
        if let Some(slot) = self.slots.get_mut(kind as usize) {
            match slot {
                Some(finding) => finding.count = finding.count.saturating_add(count),
                None => *slot = Some(Finding { kind, count, first: place }),
            }
        }
    }

    pub(crate) fn get(&self, kind: FindingKind) -> Option<&Finding<'a>> {
        self.slots.get(kind as usize)?.as_ref()
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Finding<'a>> + '_ {
        self.slots.iter().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    #[test]
    fn codes_follow_the_order_of_the_kinds() {
        assert_eq!(MAX_FINDINGS, 61);
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            assert_eq!(*kind as usize, index);
            assert_eq!(kind.code(), format!("FITI-{:03}", index + 1));
            assert!(!kind.description().is_empty());
        }
    }

    #[test]
    fn places_and_counts_are_printed() {
        let place = Place::root(Input::Fit)
            .node(Name::new(b"configurations"))
            .node(Name::new(b"conf\n1"))
            .with(Name::new(b"ramdisk"));
        let mut list = FindingList::new();
        list.add(FindingKind::ReferenceUnresolved, place);
        assert_eq!(
            list.get(FindingKind::ReferenceUnresolved).unwrap().to_string(),
            "FITI-027 [medium] reference to an image that does not exist: \
             /configurations/conf\\n1 (ramdisk)"
        );
        list.add(FindingKind::ReferenceUnresolved, Place::root(Input::Fit));
        let finding = list.get(FindingKind::ReferenceUnresolved).unwrap();
        assert_eq!((finding.count, finding.first), (2, place));
        assert!(finding.to_string().ends_with("(ramdisk) and 1 more"));
        assert_eq!(list.iter().count(), 1);
        assert_eq!(Place::root(Input::Control).to_string(), "control tree /");
    }
}
