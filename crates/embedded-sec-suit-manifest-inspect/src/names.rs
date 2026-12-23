//! Numbers of draft-ietf-suit-manifest-38 and its extension drafts, and COSE
//! algorithm identifiers from the IANA registry (copy of 2026-12-23).

use core::fmt;

macro_rules! code_enum {
    ($(#[$meta:meta])* $name:ident { $($variant:ident = $code:literal, $label:literal;)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum $name {
            $(#[doc = $label] $variant,)+
            /// A code this crate does not know. Codes outside the `i64` range
            /// are clamped to it.
            Unknown(i64),
        }

        impl $name {
            /// Every value this crate knows.
            pub const KNOWN: &'static [Self] = &[$(Self::$variant),+];

            /// Maps the encoded integer.
            #[must_use]
            pub const fn from_code(code: i64) -> Self {
                match code {
                    $($code => Self::$variant,)+
                    _ => Self::Unknown(code),
                }
            }

            /// The encoded integer.
            #[must_use]
            pub const fn code(self) -> i64 {
                match self {
                    $(Self::$variant => $code,)+
                    Self::Unknown(code) => code,
                }
            }

            /// Short name for output.
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self {
                    $(Self::$variant => $label,)+
                    Self::Unknown(_) => "unknown",
                }
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{} ({})", self.label(), self.code())
            }
        }
    };
}

code_enum! {
    /// Conditions and directives of a command sequence.
    Command {
        VendorIdentifier = 1, "condition-vendor-identifier";
        ClassIdentifier = 2, "condition-class-identifier";
        ImageMatch = 3, "condition-image-match";
        UseBefore = 4, "condition-use-before";
        ComponentSlot = 5, "condition-component-slot";
        CheckContent = 6, "condition-check-content";
        DependencyIntegrity = 7, "condition-dependency-integrity";
        IsDependency = 8, "condition-is-dependency";
        ProcessDependency = 11, "directive-process-dependency";
        SetComponentIndex = 12, "directive-set-component-index";
        Abort = 14, "condition-abort";
        TryEach = 15, "directive-try-each";
        Write = 18, "directive-write";
        SetParameters = 19, "directive-set-parameters";
        OverrideParameters = 20, "directive-override-parameters";
        Fetch = 21, "directive-fetch";
        Copy = 22, "directive-copy";
        Invoke = 23, "directive-invoke";
        DeviceIdentifier = 24, "condition-device-identifier";
        ImageNotMatch = 25, "condition-image-not-match";
        MinimumBattery = 26, "condition-minimum-battery";
        UpdateAuthorized = 27, "condition-update-authorized";
        Version = 28, "condition-version";
        Wait = 29, "directive-wait";
        Swap = 31, "directive-swap";
        RunSequence = 32, "directive-run-sequence";
        Unlink = 33, "directive-unlink";
        OverrideMultiple = 34, "directive-override-multiple";
        CopyParameters = 35, "directive-copy-params";
    }
}

code_enum! {
    /// Parameters set by the parameter directives.
    Parameter {
        VendorIdentifier = 1, "vendor-identifier";
        ClassIdentifier = 2, "class-identifier";
        ImageDigest = 3, "image-digest";
        UseBefore = 4, "use-before";
        ComponentSlot = 5, "component-slot";
        StrictOrder = 12, "strict-order";
        SoftFailure = 13, "soft-failure";
        ImageSize = 14, "image-size";
        Content = 18, "content";
        EncryptionInfo = 19, "encryption-info";
        Uri = 21, "uri";
        SourceComponent = 22, "source-component";
        InvokeArguments = 23, "invoke-args";
        DeviceIdentifier = 24, "device-identifier";
        FetchArguments = 25, "fetch-arguments";
        MinimumBattery = 26, "minimum-battery";
        UpdatePriority = 27, "update-priority";
        Version = 28, "version";
        WaitInfo = 29, "wait-info";
        ComponentMetadata = 30, "component-metadata";
    }
}

code_enum! {
    /// Digest algorithms named by the draft (§10, Appendix A).
    DigestAlgorithm {
        Sha256 = -16, "SHA-256";
        Shake128 = -18, "SHAKE128";
        Sha384 = -43, "SHA-384";
        Sha512 = -44, "SHA-512";
        Shake256 = -45, "SHAKE256";
    }
}

code_enum! {
    /// Signature and MAC algorithms of the IANA COSE registry.
    Algorithm {
        Hmac256Tag64 = 4, "HMAC 256/64";
        Hmac256 = 5, "HMAC 256/256";
        Hmac384 = 6, "HMAC 384/384";
        Hmac512 = 7, "HMAC 512/512";
        AesMac128Tag64 = 14, "AES-MAC 128/64";
        AesMac256Tag64 = 15, "AES-MAC 256/64";
        AesMac128Tag128 = 25, "AES-MAC 128/128";
        AesMac256Tag128 = 26, "AES-MAC 256/128";
        Es256 = -7, "ES256";
        EdDsa = -8, "EdDSA";
        Esp256 = -9, "ESP256";
        Ed25519 = -19, "Ed25519";
        Es384 = -35, "ES384";
        Es512 = -36, "ES512";
        Ps256 = -37, "PS256";
        Ps384 = -38, "PS384";
        Ps512 = -39, "PS512";
        HssLms = -46, "HSS-LMS";
        Es256k = -47, "ES256K";
        MlDsa44 = -48, "ML-DSA-44";
        MlDsa65 = -49, "ML-DSA-65";
        MlDsa87 = -50, "ML-DSA-87";
        Esp384 = -51, "ESP384";
        Esp512 = -52, "ESP512";
        Ed448 = -53, "Ed448";
        Rs256 = -257, "RS256";
        Rs384 = -258, "RS384";
        Rs512 = -259, "RS512";
        WalnutDsa = -260, "WalnutDSA";
        Esb256 = -265, "ESB256";
        Esb320 = -266, "ESB320";
        Esb384 = -267, "ESB384";
        Esb512 = -268, "ESB512";
        Rs1 = -65535, "RS1";
    }
}

/// Codes below this are application specific (§8.4.9, §8.4.11).
const CUSTOM_BELOW: i64 = -256;

impl Command {
    /// An application-specific command: a code below -256.
    #[must_use]
    pub const fn is_custom(self) -> bool {
        matches!(self, Self::Unknown(code) if code < CUSTOM_BELOW)
    }

    /// Commands Appendix A allows in the shared sequence: every condition,
    /// and four directives.
    pub(crate) const fn allowed_in_shared(self) -> bool {
        !matches!(
            self,
            Self::ProcessDependency
                | Self::Write
                | Self::SetParameters
                | Self::Fetch
                | Self::Copy
                | Self::Invoke
                | Self::Wait
                | Self::Swap
                | Self::Unlink
                | Self::OverrideMultiple
                | Self::CopyParameters
                | Self::Unknown(_)
        )
    }

    /// The parameter a command cannot work without.
    pub(crate) const fn required_parameter(self) -> Option<Parameter> {
        match self {
            Self::VendorIdentifier => Some(Parameter::VendorIdentifier),
            Self::ClassIdentifier => Some(Parameter::ClassIdentifier),
            Self::DeviceIdentifier => Some(Parameter::DeviceIdentifier),
            Self::ImageMatch | Self::ImageNotMatch | Self::DependencyIntegrity => {
                Some(Parameter::ImageDigest)
            }
            Self::UseBefore => Some(Parameter::UseBefore),
            Self::ComponentSlot => Some(Parameter::ComponentSlot),
            Self::CheckContent | Self::Write => Some(Parameter::Content),
            Self::Fetch => Some(Parameter::Uri),
            Self::Copy | Self::Swap => Some(Parameter::SourceComponent),
            Self::MinimumBattery => Some(Parameter::MinimumBattery),
            Self::Version => Some(Parameter::Version),
            Self::Wait => Some(Parameter::WaitInfo),
            _ => None,
        }
    }
}

impl Parameter {
    /// An application-specific parameter: a code below -256.
    #[must_use]
    pub const fn is_custom(self) -> bool {
        matches!(self, Self::Unknown(code) if code < CUSTOM_BELOW)
    }
}

impl DigestAlgorithm {
    /// Digest length in bytes, `None` for an unknown algorithm.
    #[must_use]
    pub const fn digest_len(self) -> Option<usize> {
        match self {
            Self::Sha256 | Self::Shake128 => Some(32),
            Self::Sha384 => Some(48),
            Self::Sha512 | Self::Shake256 => Some(64),
            Self::Unknown(_) => None,
        }
    }
}

/// What a COSE algorithm is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmPurpose {
    /// Digital signature.
    Signature,
    /// Message authentication code with a shared key.
    Mac,
    /// Not in this crate's table.
    Unknown,
}

/// State of a COSE algorithm in the IANA registry on 2026-12-23. The registry
/// changes; this table does not follow it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AlgorithmStatus {
    /// "Recommended: Yes".
    Recommended,
    /// "Recommended: No".
    NotRecommended,
    /// "Deprecated" since RFC 9864: the identifier does not name the curve.
    Deprecated,
    /// Built on SHA-1.
    Weak,
    /// Not in this crate's table.
    Unknown,
}

impl Algorithm {
    /// Signature or MAC.
    #[must_use]
    pub const fn purpose(self) -> AlgorithmPurpose {
        match self {
            Self::Unknown(_) => AlgorithmPurpose::Unknown,
            Self::Hmac256Tag64
            | Self::Hmac256
            | Self::Hmac384
            | Self::Hmac512
            | Self::AesMac128Tag64
            | Self::AesMac256Tag64
            | Self::AesMac128Tag128
            | Self::AesMac256Tag128 => AlgorithmPurpose::Mac,
            _ => AlgorithmPurpose::Signature,
        }
    }

    /// Whether a signature or MAC of `len` bytes can belong to the algorithm.
    /// `None` if this is not judged: an unknown algorithm, HSS-LMS and
    /// WalnutDSA. An empty one never fits.
    ///
    /// ES256, ES384 and ES512 do not name the curve, so the lengths for
    /// P-256, P-384 and P-521 all fit. RSA needs a key of 2048 bits or more
    /// (RFC 8230 §6.1, RFC 8812 §2).
    #[must_use]
    pub const fn length_fits(self, len: usize) -> Option<bool> {
        if len == 0 {
            return Some(false);
        }
        let fits = match self {
            Self::Hmac256Tag64 | Self::AesMac128Tag64 | Self::AesMac256Tag64 => len == 8,
            Self::AesMac128Tag128 | Self::AesMac256Tag128 => len == 16,
            Self::Hmac256 => len == 32,
            Self::Hmac384 => len == 48,
            Self::Hmac512 => len == 64,
            Self::Es256 | Self::Es384 | Self::Es512 => matches!(len, 64 | 96 | 132),
            Self::Esp256 | Self::Esb256 | Self::Es256k | Self::Ed25519 => len == 64,
            Self::Esb320 => len == 80,
            Self::Esp384 | Self::Esb384 => len == 96,
            Self::Esb512 => len == 128,
            Self::Esp512 => len == 132,
            Self::EdDsa => matches!(len, 64 | 114),
            Self::Ed448 => len == 114,
            Self::MlDsa44 => len == 2420,
            Self::MlDsa65 => len == 3309,
            Self::MlDsa87 => len == 4627,
            Self::Ps256
            | Self::Ps384
            | Self::Ps512
            | Self::Rs256
            | Self::Rs384
            | Self::Rs512
            | Self::Rs1 => len >= 256,
            Self::HssLms | Self::WalnutDsa | Self::Unknown(_) => return None,
        };
        Some(fits)
    }

    /// Registry state.
    #[must_use]
    pub const fn status(self) -> AlgorithmStatus {
        match self {
            Self::Unknown(_) => AlgorithmStatus::Unknown,
            Self::Rs1 => AlgorithmStatus::Weak,
            Self::Es256 | Self::Es384 | Self::Es512 | Self::EdDsa => AlgorithmStatus::Deprecated,
            Self::Es256k
            | Self::Rs256
            | Self::Rs384
            | Self::Rs512
            | Self::WalnutDsa
            | Self::Esb256
            | Self::Esb320
            | Self::Esb384
            | Self::Esb512 => AlgorithmStatus::NotRecommended,
            _ => AlgorithmStatus::Recommended,
        }
    }
}

/// Parts of a manifest that hold a command sequence, text or CoSWID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Section {
    /// Shared sequence in the common part; runs before every other sequence.
    Shared,
    /// dependency-resolution (15).
    DependencyResolution,
    /// payload-fetch (16).
    PayloadFetch,
    /// candidate-verification (18).
    CandidateVerification,
    /// install (20).
    Install,
    /// validate (7).
    Validate,
    /// load (8).
    Load,
    /// invoke (9).
    Invoke,
    /// uninstall (24).
    Uninstall,
    /// text (23).
    Text,
    /// CoSWID (14).
    Coswid,
}

/// Number of [`Section`] values.
pub(crate) const SECTION_COUNT: usize = 11;

impl Section {
    /// All sections; the command sequences come first, in the order the flow
    /// analysis walks them.
    pub const ALL: [Self; SECTION_COUNT] = [
        Self::Shared,
        Self::DependencyResolution,
        Self::PayloadFetch,
        Self::CandidateVerification,
        Self::Install,
        Self::Validate,
        Self::Load,
        Self::Invoke,
        Self::Uninstall,
        Self::Text,
        Self::Coswid,
    ];

    /// Key in the manifest, `None` for the shared sequence.
    #[must_use]
    pub const fn key(self) -> Option<u64> {
        match self {
            Self::Shared => None,
            Self::DependencyResolution => Some(15),
            Self::PayloadFetch => Some(16),
            Self::CandidateVerification => Some(18),
            Self::Install => Some(20),
            Self::Validate => Some(7),
            Self::Load => Some(8),
            Self::Invoke => Some(9),
            Self::Uninstall => Some(24),
            Self::Text => Some(23),
            Self::Coswid => Some(14),
        }
    }

    pub(crate) fn from_key(key: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.key() == Some(key))
    }

    /// May be moved to the envelope and replaced by a digest.
    #[must_use]
    pub const fn is_severable(self) -> bool {
        !matches!(
            self,
            Self::Shared | Self::Validate | Self::Load | Self::Invoke | Self::Uninstall
        )
    }

    /// Holds commands (not text or CoSWID).
    #[must_use]
    pub const fn is_sequence(self) -> bool {
        !matches!(self, Self::Text | Self::Coswid)
    }

    /// Short name for output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Shared => "shared-sequence",
            Self::DependencyResolution => "dependency-resolution",
            Self::PayloadFetch => "payload-fetch",
            Self::CandidateVerification => "candidate-verification",
            Self::Install => "install",
            Self::Validate => "validate",
            Self::Load => "load",
            Self::Invoke => "invoke",
            Self::Uninstall => "uninstall",
            Self::Text => "text",
            Self::Coswid => "coswid",
        }
    }

    pub(crate) const fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn codes_round_trip() {
        for c in Command::KNOWN {
            assert_eq!(Command::from_code(c.code()), *c);
            assert!((0..64).contains(&c.code()), "fits CommandSet");
        }
        for p in Parameter::KNOWN {
            assert_eq!(Parameter::from_code(p.code()), *p);
            assert!((0..32).contains(&p.code()), "fits the flow tables");
        }
        for a in Algorithm::KNOWN {
            assert_eq!(Algorithm::from_code(a.code()), *a);
            assert_ne!(a.purpose(), AlgorithmPurpose::Unknown);
            assert_ne!(a.status(), AlgorithmStatus::Unknown);
        }
        for d in DigestAlgorithm::KNOWN {
            assert_eq!(DigestAlgorithm::from_code(d.code()), *d);
            assert!(d.digest_len().is_some());
        }
        assert_eq!(Command::from_code(0), Command::Unknown(0));
        assert_eq!(DigestAlgorithm::from_code(-14).digest_len(), None);
    }

    #[test]
    fn custom_starts_below_minus_256() {
        assert!(!Command::from_code(-256).is_custom());
        assert!(Command::from_code(-257).is_custom());
        assert!(!Parameter::from_code(-256).is_custom());
        assert!(Parameter::from_code(-257).is_custom());
        assert!(!Command::from_code(99).is_custom());
    }

    #[test]
    fn sections_map_to_keys() {
        for (index, section) in Section::ALL.into_iter().enumerate() {
            assert_eq!(section.index(), index);
            if let Some(key) = section.key() {
                assert_eq!(Section::from_key(key), Some(section));
            }
        }
        assert_eq!(Section::from_key(17), None);
        assert_eq!(Section::Install.to_string(), "install");
        assert_eq!(Command::Fetch.to_string(), "directive-fetch (21)");
    }

    #[test]
    fn purposes() {
        assert_eq!(Algorithm::Hmac256.purpose(), AlgorithmPurpose::Mac);
        assert_eq!(Algorithm::Es256.purpose(), AlgorithmPurpose::Signature);
        assert_eq!(Algorithm::Es256.status(), AlgorithmStatus::Deprecated);
        assert_eq!(Algorithm::Esp256.status(), AlgorithmStatus::Recommended);
        assert_eq!(Algorithm::Rs1.status(), AlgorithmStatus::Weak);
    }

    #[test]
    fn signature_lengths() {
        for a in Algorithm::KNOWN {
            assert_eq!(a.length_fits(0), Some(false));
        }
        assert_eq!(Algorithm::Unknown(-999).length_fits(0), Some(false));
        assert_eq!(Algorithm::Unknown(-999).length_fits(1), None);
        assert_eq!(Algorithm::HssLms.length_fits(1), None);
        for (algorithm, len) in [
            (Algorithm::Esp256, 64),
            (Algorithm::Esp384, 96),
            (Algorithm::Esp512, 132),
            (Algorithm::Ed25519, 64),
            (Algorithm::Ed448, 114),
            (Algorithm::MlDsa44, 2420),
            (Algorithm::Hmac256, 32),
            (Algorithm::Hmac256Tag64, 8),
        ] {
            assert_eq!(algorithm.length_fits(len), Some(true));
            assert_eq!(algorithm.length_fits(len - 1), Some(false));
            assert_eq!(algorithm.length_fits(len + 1), Some(false));
        }
        assert_eq!(Algorithm::Es256.length_fits(96), Some(true));
        assert_eq!(Algorithm::Ps256.length_fits(255), Some(false));
        assert_eq!(Algorithm::Ps256.length_fits(384), Some(true));
    }
}
