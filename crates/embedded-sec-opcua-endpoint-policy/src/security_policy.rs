use core::fmt;

/// Start of every security policy URI.
const PREFIX: &[u8] = b"http://opcfoundation.org/UA/SecurityPolicy#";

/// A security policy, recognised by its URI.
///
/// Comparison is exact, as in the client libraries that were read. A URI with
/// other letter case, a space or an additional character is [`Unknown`].
///
/// [`Unknown`]: SecurityPolicy::Unknown
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityPolicy {
    /// No URI: null or empty.
    NotGiven,
    /// `None`: no algorithms at all.
    None,
    /// `Basic128Rsa15`.
    Basic128Rsa15,
    /// `Basic256`.
    Basic256,
    /// `Basic256Sha256`.
    Basic256Sha256,
    /// `Aes128_Sha256_RsaOaep`.
    Aes128Sha256RsaOaep,
    /// `Aes256_Sha256_RsaPss`.
    Aes256Sha256RsaPss,
    /// `RSA_DH_AesGcm`.
    RsaDhAesGcm,
    /// `RSA_DH_ChaChaPoly`.
    RsaDhChaChaPoly,
    /// `ECC_nistP256`.
    EccNistP256,
    /// `ECC_nistP384`.
    EccNistP384,
    /// `ECC_brainpoolP256r1`.
    EccBrainpoolP256r1,
    /// `ECC_brainpoolP384r1`.
    EccBrainpoolP384r1,
    /// `ECC_curve25519`.
    EccCurve25519,
    /// `ECC_curve448`.
    EccCurve448,
    /// `ECC_curve25519_ChaCha20Poly1305`.
    EccCurve25519ChaCha20Poly1305,
    /// `ECC_curve448_ChaCha20Poly1305`.
    EccCurve448ChaCha20Poly1305,
    /// `ECC_nistP256_AesGcm`.
    EccNistP256AesGcm,
    /// `ECC_nistP256_ChaChaPoly`.
    EccNistP256ChaChaPoly,
    /// `ECC_nistP384_AesGcm`.
    EccNistP384AesGcm,
    /// `ECC_nistP384_ChaChaPoly`.
    EccNistP384ChaChaPoly,
    /// `ECC_brainpoolP256r1_AesGcm`.
    EccBrainpoolP256r1AesGcm,
    /// `ECC_brainpoolP256r1_ChaChaPoly`.
    EccBrainpoolP256r1ChaChaPoly,
    /// `ECC_brainpoolP384r1_AesGcm`.
    EccBrainpoolP384r1AesGcm,
    /// `ECC_brainpoolP384r1_ChaChaPoly`.
    EccBrainpoolP384r1ChaChaPoly,
    /// `ECC_curve25519_AesGcm`.
    EccCurve25519AesGcm,
    /// `ECC_curve25519_ChaChaPoly`.
    EccCurve25519ChaChaPoly,
    /// `ECC_curve448_AesGcm`.
    EccCurve448AesGcm,
    /// `ECC_curve448_ChaChaPoly`.
    EccCurve448ChaChaPoly,
    /// `PubSub-Aes128-CTR` or `PubSub-Aes256-CTR`. Real policies, but not for
    /// endpoints of a server.
    PubSub,
    /// Any other URI. The URI itself is not kept.
    Unknown,
}

/// What the profile page of the OPC Foundation said about a policy on
/// 2026-12-23 (profile group "UACore 1.05").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PolicyStatus {
    /// The policy `None`.
    NoSecurity,
    /// Released and not deprecated.
    Current,
    /// Deprecated; the page names no weakness. These are the first ECC
    /// policies, replaced in 2026.
    Superseded,
    /// Deprecated for a stated reason, or not to be supported any more.
    Deprecated,
    /// Not meant for endpoints of a server.
    NotForEndpoints,
    /// No URI.
    NotGiven,
    /// Not in the list of this crate.
    Unknown,
}

/// Kind of key that the certificate of a policy holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyKind {
    Rsa,
    Ecc,
}

impl SecurityPolicy {
    /// Recognises a policy URI. An empty string is [`NotGiven`](Self::NotGiven).
    #[must_use]
    pub fn from_uri(uri: &str) -> Self {
        Self::from_uri_bytes(uri.as_bytes())
    }

    pub(crate) fn from_uri_bytes(uri: &[u8]) -> Self {
        if uri.is_empty() {
            return Self::NotGiven;
        }
        let Some(name) = uri.strip_prefix(PREFIX) else {
            return Self::Unknown;
        };
        match name {
            b"None" => Self::None,
            b"Basic128Rsa15" => Self::Basic128Rsa15,
            b"Basic256" => Self::Basic256,
            b"Basic256Sha256" => Self::Basic256Sha256,
            b"Aes128_Sha256_RsaOaep" => Self::Aes128Sha256RsaOaep,
            b"Aes256_Sha256_RsaPss" => Self::Aes256Sha256RsaPss,
            b"RSA_DH_AesGcm" => Self::RsaDhAesGcm,
            b"RSA_DH_ChaChaPoly" => Self::RsaDhChaChaPoly,
            b"ECC_nistP256" => Self::EccNistP256,
            b"ECC_nistP384" => Self::EccNistP384,
            b"ECC_brainpoolP256r1" => Self::EccBrainpoolP256r1,
            b"ECC_brainpoolP384r1" => Self::EccBrainpoolP384r1,
            b"ECC_curve25519" => Self::EccCurve25519,
            b"ECC_curve448" => Self::EccCurve448,
            b"ECC_curve25519_ChaCha20Poly1305" => Self::EccCurve25519ChaCha20Poly1305,
            b"ECC_curve448_ChaCha20Poly1305" => Self::EccCurve448ChaCha20Poly1305,
            b"ECC_nistP256_AesGcm" => Self::EccNistP256AesGcm,
            b"ECC_nistP256_ChaChaPoly" => Self::EccNistP256ChaChaPoly,
            b"ECC_nistP384_AesGcm" => Self::EccNistP384AesGcm,
            b"ECC_nistP384_ChaChaPoly" => Self::EccNistP384ChaChaPoly,
            b"ECC_brainpoolP256r1_AesGcm" => Self::EccBrainpoolP256r1AesGcm,
            b"ECC_brainpoolP256r1_ChaChaPoly" => Self::EccBrainpoolP256r1ChaChaPoly,
            b"ECC_brainpoolP384r1_AesGcm" => Self::EccBrainpoolP384r1AesGcm,
            b"ECC_brainpoolP384r1_ChaChaPoly" => Self::EccBrainpoolP384r1ChaChaPoly,
            b"ECC_curve25519_AesGcm" => Self::EccCurve25519AesGcm,
            b"ECC_curve25519_ChaChaPoly" => Self::EccCurve25519ChaChaPoly,
            b"ECC_curve448_AesGcm" => Self::EccCurve448AesGcm,
            b"ECC_curve448_ChaChaPoly" => Self::EccCurve448ChaChaPoly,
            b"PubSub-Aes128-CTR" | b"PubSub-Aes256-CTR" => Self::PubSub,
            _ => Self::Unknown,
        }
    }

    /// Release status of the policy.
    #[must_use]
    pub const fn status(self) -> PolicyStatus {
        match self {
            Self::NotGiven => PolicyStatus::NotGiven,
            Self::None => PolicyStatus::NoSecurity,
            Self::Basic128Rsa15 | Self::Basic256 | Self::EccCurve25519 | Self::EccCurve448 => {
                PolicyStatus::Deprecated
            }
            Self::EccNistP256
            | Self::EccNistP384
            | Self::EccBrainpoolP256r1
            | Self::EccBrainpoolP384r1
            | Self::EccCurve25519ChaCha20Poly1305
            | Self::EccCurve448ChaCha20Poly1305 => PolicyStatus::Superseded,
            Self::Basic256Sha256
            | Self::Aes128Sha256RsaOaep
            | Self::Aes256Sha256RsaPss
            | Self::RsaDhAesGcm
            | Self::RsaDhChaChaPoly
            | Self::EccNistP256AesGcm
            | Self::EccNistP256ChaChaPoly
            | Self::EccNistP384AesGcm
            | Self::EccNistP384ChaChaPoly
            | Self::EccBrainpoolP256r1AesGcm
            | Self::EccBrainpoolP256r1ChaChaPoly
            | Self::EccBrainpoolP384r1AesGcm
            | Self::EccBrainpoolP384r1ChaChaPoly
            | Self::EccCurve25519AesGcm
            | Self::EccCurve25519ChaChaPoly
            | Self::EccCurve448AesGcm
            | Self::EccCurve448ChaChaPoly => PolicyStatus::Current,
            Self::PubSub => PolicyStatus::NotForEndpoints,
            Self::Unknown => PolicyStatus::Unknown,
        }
    }

    /// Short name. For recognised policies the part of the URI behind `#`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::NotGiven => "not given",
            Self::None => "None",
            Self::Basic128Rsa15 => "Basic128Rsa15",
            Self::Basic256 => "Basic256",
            Self::Basic256Sha256 => "Basic256Sha256",
            Self::Aes128Sha256RsaOaep => "Aes128_Sha256_RsaOaep",
            Self::Aes256Sha256RsaPss => "Aes256_Sha256_RsaPss",
            Self::RsaDhAesGcm => "RSA_DH_AesGcm",
            Self::RsaDhChaChaPoly => "RSA_DH_ChaChaPoly",
            Self::EccNistP256 => "ECC_nistP256",
            Self::EccNistP384 => "ECC_nistP384",
            Self::EccBrainpoolP256r1 => "ECC_brainpoolP256r1",
            Self::EccBrainpoolP384r1 => "ECC_brainpoolP384r1",
            Self::EccCurve25519 => "ECC_curve25519",
            Self::EccCurve448 => "ECC_curve448",
            Self::EccCurve25519ChaCha20Poly1305 => "ECC_curve25519_ChaCha20Poly1305",
            Self::EccCurve448ChaCha20Poly1305 => "ECC_curve448_ChaCha20Poly1305",
            Self::EccNistP256AesGcm => "ECC_nistP256_AesGcm",
            Self::EccNistP256ChaChaPoly => "ECC_nistP256_ChaChaPoly",
            Self::EccNistP384AesGcm => "ECC_nistP384_AesGcm",
            Self::EccNistP384ChaChaPoly => "ECC_nistP384_ChaChaPoly",
            Self::EccBrainpoolP256r1AesGcm => "ECC_brainpoolP256r1_AesGcm",
            Self::EccBrainpoolP256r1ChaChaPoly => "ECC_brainpoolP256r1_ChaChaPoly",
            Self::EccBrainpoolP384r1AesGcm => "ECC_brainpoolP384r1_AesGcm",
            Self::EccBrainpoolP384r1ChaChaPoly => "ECC_brainpoolP384r1_ChaChaPoly",
            Self::EccCurve25519AesGcm => "ECC_curve25519_AesGcm",
            Self::EccCurve25519ChaChaPoly => "ECC_curve25519_ChaChaPoly",
            Self::EccCurve448AesGcm => "ECC_curve448_AesGcm",
            Self::EccCurve448ChaChaPoly => "ECC_curve448_ChaChaPoly",
            Self::PubSub => "PubSub policy",
            Self::Unknown => "unknown policy",
        }
    }

    /// Whether the policy has algorithms that can sign and encrypt for a
    /// server endpoint, whatever their quality.
    pub(crate) const fn has_algorithms(self) -> bool {
        matches!(
            self.status(),
            PolicyStatus::Current | PolicyStatus::Superseded | PolicyStatus::Deprecated
        )
    }

    /// Key kind of a policy with algorithms, `None` for the others.
    pub(crate) const fn key_kind(self) -> Option<KeyKind> {
        match self {
            Self::Basic128Rsa15
            | Self::Basic256
            | Self::Basic256Sha256
            | Self::Aes128Sha256RsaOaep
            | Self::Aes256Sha256RsaPss
            | Self::RsaDhAesGcm
            | Self::RsaDhChaChaPoly => Some(KeyKind::Rsa),
            _ => {
                if self.has_algorithms() {
                    Some(KeyKind::Ecc)
                } else {
                    None
                }
            }
        }
    }

    /// ECC and RSA-DH policies need the key exchange of a secure channel, so
    /// a user token cannot use them with mode None (OPC 10000-4, 7.41).
    pub(crate) const fn needs_secure_channel(self) -> bool {
        matches!(self, Self::RsaDhAesGcm | Self::RsaDhChaChaPoly)
            || matches!(self.key_kind(), Some(KeyKind::Ecc))
    }
}

impl fmt::Display for SecurityPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    /// Names and status as listed on 2026-12-23. 28 entries plus the two for
    /// PubSub make the 30 URIs of the profile page.
    const LISTED: [(&str, PolicyStatus); 28] = [
        ("None", PolicyStatus::NoSecurity),
        ("Basic128Rsa15", PolicyStatus::Deprecated),
        ("Basic256", PolicyStatus::Deprecated),
        ("Basic256Sha256", PolicyStatus::Current),
        ("Aes128_Sha256_RsaOaep", PolicyStatus::Current),
        ("Aes256_Sha256_RsaPss", PolicyStatus::Current),
        ("RSA_DH_AesGcm", PolicyStatus::Current),
        ("RSA_DH_ChaChaPoly", PolicyStatus::Current),
        ("ECC_nistP256", PolicyStatus::Superseded),
        ("ECC_nistP384", PolicyStatus::Superseded),
        ("ECC_brainpoolP256r1", PolicyStatus::Superseded),
        ("ECC_brainpoolP384r1", PolicyStatus::Superseded),
        ("ECC_curve25519", PolicyStatus::Deprecated),
        ("ECC_curve448", PolicyStatus::Deprecated),
        ("ECC_curve25519_ChaCha20Poly1305", PolicyStatus::Superseded),
        ("ECC_curve448_ChaCha20Poly1305", PolicyStatus::Superseded),
        ("ECC_nistP256_AesGcm", PolicyStatus::Current),
        ("ECC_nistP256_ChaChaPoly", PolicyStatus::Current),
        ("ECC_nistP384_AesGcm", PolicyStatus::Current),
        ("ECC_nistP384_ChaChaPoly", PolicyStatus::Current),
        ("ECC_brainpoolP256r1_AesGcm", PolicyStatus::Current),
        ("ECC_brainpoolP256r1_ChaChaPoly", PolicyStatus::Current),
        ("ECC_brainpoolP384r1_AesGcm", PolicyStatus::Current),
        ("ECC_brainpoolP384r1_ChaChaPoly", PolicyStatus::Current),
        ("ECC_curve25519_AesGcm", PolicyStatus::Current),
        ("ECC_curve25519_ChaChaPoly", PolicyStatus::Current),
        ("ECC_curve448_AesGcm", PolicyStatus::Current),
        ("ECC_curve448_ChaChaPoly", PolicyStatus::Current),
    ];

    #[test]
    fn listed_uris_have_name_and_status() {
        for (name, status) in LISTED {
            let uri = format!("http://opcfoundation.org/UA/SecurityPolicy#{name}");
            let policy = SecurityPolicy::from_uri(&uri);
            assert_eq!(policy.name(), name);
            assert_eq!(policy.status(), status, "{name}");
        }
    }

    #[test]
    fn pubsub_policies_are_not_for_endpoints() {
        for name in ["PubSub-Aes128-CTR", "PubSub-Aes256-CTR"] {
            let uri = format!("http://opcfoundation.org/UA/SecurityPolicy#{name}");
            assert_eq!(
                SecurityPolicy::from_uri(&uri).status(),
                PolicyStatus::NotForEndpoints
            );
        }
    }

    #[test]
    fn similar_uris_stay_unknown() {
        for uri in [
            "http://opcfoundation.org/UA/SecurityPolicy#",
            "http://opcfoundation.org/UA/SecurityPolicy#none",
            "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256 ",
            " http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            "https://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
            "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256\0",
            "Basic256Sha256",
            " ",
        ] {
            assert_eq!(SecurityPolicy::from_uri(uri), SecurityPolicy::Unknown);
        }
        assert_eq!(SecurityPolicy::from_uri(""), SecurityPolicy::NotGiven);
    }

    #[test]
    fn key_kinds() {
        assert_eq!(SecurityPolicy::RsaDhAesGcm.key_kind(), Some(KeyKind::Rsa));
        assert_eq!(SecurityPolicy::EccNistP256.key_kind(), Some(KeyKind::Ecc));
        assert_eq!(SecurityPolicy::None.key_kind(), None);
        assert_eq!(SecurityPolicy::Unknown.key_kind(), None);
        assert_eq!(SecurityPolicy::PubSub.key_kind(), None);
        assert!(SecurityPolicy::RsaDhAesGcm.needs_secure_channel());
        assert!(SecurityPolicy::EccCurve448AesGcm.needs_secure_channel());
        assert!(!SecurityPolicy::Basic256Sha256.needs_secure_channel());
        assert!(!SecurityPolicy::None.needs_secure_channel());
    }
}
