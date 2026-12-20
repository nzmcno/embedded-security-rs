use core::fmt;

/// Errors returned by the Neighbor Discovery reader and option decoders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before the fixed part of the message (or a field) was read.
    Truncated,
    /// The ICMPv6 type is not a Neighbor Discovery message (133..=137).
    /// Carries the observed type.
    NotNeighborDiscovery(u8),
    /// An option has length 0 (RFC 4861 §4.6: invalid, message must be
    /// discarded). Carries the option type.
    ZeroLengthOption(u8),
    /// An option's length runs past the end of the message. Carries the
    /// option type.
    OptionOverrun(u8),
    /// An option's length field is invalid for its type.
    InvalidOptionLength {
        /// Option type.
        option_type: u8,
        /// Observed length in units of 8 octets.
        length: u8,
    },
    /// A prefix length above 128, or inconsistent with the option length.
    InvalidPrefixLength(u8),
    /// Route Information option with the reserved preference `10`
    /// (RFC 4191 §2.3: the option must be ignored).
    ReservedRoutePreference,
    /// PREF64 prefix length code outside 0..=5 (RFC 8781 §4). Carries the code.
    InvalidPref64Code(u8),
    /// A link-layer address option carries a group (multicast/broadcast) or
    /// all-zero MAC address.
    InvalidLinkLayerAddress,
    /// A DNSSL domain name is malformed: label longer than 63 octets
    /// (includes compression pointers), name longer than 255 octets, or name
    /// not terminated inside the option.
    InvalidDomainName,
    /// Bytes after the last DNSSL domain name are not zero padding.
    NonZeroPadding,
    /// A caller-provided output buffer is too small.
    BufferTooSmall,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::NotNeighborDiscovery(t) => {
                write!(f, "icmpv6 type {t} is not a neighbor discovery message")
            }
            Self::ZeroLengthOption(t) => write!(f, "option type {t} has length zero"),
            Self::OptionOverrun(t) => write!(f, "option type {t} runs past the message end"),
            Self::InvalidOptionLength {
                option_type,
                length,
            } => write!(f, "option type {option_type} has invalid length {length}"),
            Self::InvalidPrefixLength(n) => write!(f, "invalid prefix length {n}"),
            Self::ReservedRoutePreference => {
                f.write_str("route information option uses the reserved preference")
            }
            Self::InvalidPref64Code(c) => write!(f, "invalid pref64 prefix length code {c}"),
            Self::InvalidLinkLayerAddress => {
                f.write_str("link-layer address option carries a group or zero mac")
            }
            Self::InvalidDomainName => f.write_str("malformed dnssl domain name"),
            Self::NonZeroPadding => f.write_str("non-zero padding after dnssl domain names"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_carries_observed_values() {
        assert_eq!(Error::Truncated.to_string(), "input truncated");
        assert!(Error::NotNeighborDiscovery(128).to_string().contains("128"));
        assert!(Error::ZeroLengthOption(3).to_string().contains('3'));
        assert!(Error::OptionOverrun(25).to_string().contains("25"));
        let s = Error::InvalidOptionLength {
            option_type: 5,
            length: 2,
        }
        .to_string();
        assert!(s.contains('5') && s.contains('2'));
        assert!(Error::InvalidPrefixLength(129).to_string().contains("129"));
        assert!(Error::InvalidPref64Code(7).to_string().contains('7'));
        assert!(!Error::ReservedRoutePreference.to_string().is_empty());
        assert!(!Error::InvalidLinkLayerAddress.to_string().is_empty());
        assert!(!Error::InvalidDomainName.to_string().is_empty());
        assert!(!Error::NonZeroPadding.to_string().is_empty());
        assert!(!Error::BufferTooSmall.to_string().is_empty());
    }
}
