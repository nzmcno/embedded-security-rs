//! Protocol version wire values.
//!
//! Wire values: SSL 2.0 `0x0002`, SSL 3.0 `0x0300`, TLS 1.0–1.3
//! `0x0301`–`0x0304` (RFC 2246, 4346, 5246, 8446), DTLS 1.0 `0xFEFF`,
//! DTLS 1.2 `0xFEFD`, DTLS 1.3 `0xFEFC` (RFC 4347, 6347, 9147).
//! Deprecations: SSL 2.0 by RFC 6176, SSL 3.0 by RFC 7568, TLS 1.0/1.1 and
//! DTLS 1.0 by RFC 8996.

/// Negotiated (D)TLS protocol version.
///
/// For TLS 1.3 pass the version selected via the `supported_versions`
/// extension (`0x0304`), not the legacy `0x0303` record/ServerHello value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// SSL 2.0 (prohibited, RFC 6176).
    Ssl2,
    /// SSL 3.0 (deprecated, RFC 7568).
    Ssl3,
    /// TLS 1.0 (deprecated, RFC 8996).
    Tls10,
    /// TLS 1.1 (deprecated, RFC 8996).
    Tls11,
    /// TLS 1.2.
    Tls12,
    /// TLS 1.3.
    Tls13,
    /// DTLS 1.0 (deprecated, RFC 8996).
    Dtls10,
    /// DTLS 1.2.
    Dtls12,
    /// DTLS 1.3.
    Dtls13,
    /// Any other wire value.
    Unknown(u16),
}

impl ProtocolVersion {
    /// Maps a wire value.
    #[must_use]
    pub const fn from_wire(value: u16) -> Self {
        match value {
            0x0002 => Self::Ssl2,
            0x0300 => Self::Ssl3,
            0x0301 => Self::Tls10,
            0x0302 => Self::Tls11,
            0x0303 => Self::Tls12,
            0x0304 => Self::Tls13,
            0xFEFF => Self::Dtls10,
            0xFEFD => Self::Dtls12,
            0xFEFC => Self::Dtls13,
            other => Self::Unknown(other),
        }
    }

    /// Returns the wire value.
    #[must_use]
    pub const fn to_wire(self) -> u16 {
        match self {
            Self::Ssl2 => 0x0002,
            Self::Ssl3 => 0x0300,
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
            Self::Dtls10 => 0xFEFF,
            Self::Dtls12 => 0xFEFD,
            Self::Dtls13 => 0xFEFC,
            Self::Unknown(v) => v,
        }
    }

    /// `true` for versions that IETF RFCs deprecate or prohibit.
    #[must_use]
    pub const fn is_deprecated(self) -> bool {
        matches!(
            self,
            Self::Ssl2 | Self::Ssl3 | Self::Tls10 | Self::Tls11 | Self::Dtls10
        )
    }

    /// Ordering rank comparable across TLS and DTLS (higher is newer):
    /// SSL 2.0 = 0, SSL 3.0 = 1, TLS 1.0 = 2, TLS 1.1 and DTLS 1.0 = 3
    /// (DTLS 1.0 is based on TLS 1.1), TLS 1.2 and DTLS 1.2 = 4, TLS 1.3 and
    /// DTLS 1.3 = 5. `None` for unknown values.
    #[must_use]
    pub const fn rank(self) -> Option<u8> {
        match self {
            Self::Ssl2 => Some(0),
            Self::Ssl3 => Some(1),
            Self::Tls10 => Some(2),
            Self::Tls11 | Self::Dtls10 => Some(3),
            Self::Tls12 | Self::Dtls12 => Some(4),
            Self::Tls13 | Self::Dtls13 => Some(5),
            Self::Unknown(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ProtocolVersion;

    #[test]
    fn wire_round_trip() {
        for v in [0x0002u16, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304, 0xFEFF, 0xFEFD, 0xFEFC, 0x7F1C, 0] {
            assert_eq!(ProtocolVersion::from_wire(v).to_wire(), v);
        }
    }

    #[test]
    fn deprecation_and_rank() {
        assert!(ProtocolVersion::Tls10.is_deprecated());
        assert!(ProtocolVersion::Dtls10.is_deprecated());
        assert!(!ProtocolVersion::Tls12.is_deprecated());
        assert!(!ProtocolVersion::Unknown(0x0305).is_deprecated());
        assert_eq!(ProtocolVersion::Dtls12.rank(), ProtocolVersion::Tls12.rank());
        assert!(ProtocolVersion::Tls11.rank() < ProtocolVersion::Tls12.rank());
        assert_eq!(ProtocolVersion::Unknown(1).rank(), None);
    }
}
