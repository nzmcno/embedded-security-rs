use core::fmt;

/// Errors returned by the parsers in this crate.
///
/// Parse errors are structural: the bytes cannot be decoded further. The
/// [`Analyzer`](crate::Analyzer) turns every error into a typed finding instead
/// of failing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input ended before a complete structure was read (including frames that
    /// are too short for the declared MIC or FCS).
    Truncated,
    /// MAC frame version `0b11`, which is reserved; the header layout is unknown.
    ReservedFrameVersion,
    /// MAC addressing mode `0b01`, which is reserved; the address length is unknown.
    ReservedAddressingMode,
    /// MAC frame type whose header layout this crate does not decode (reserved,
    /// multipurpose, fragment or extended frame types).
    UnsupportedFrameLayout,
    /// More IEEE 802.15.4-2015 header IEs than `MAX_HEADER_IES` without a termination IE.
    TooManyInformationElements,
    /// An IE descriptor that is not a header IE where a header IE is required.
    MalformedInformationElement,
    /// Zigbee NWK frame type `0b10`, which is reserved; the header layout is unknown.
    NwkReservedFrameType,
    /// Zigbee APS delivery mode `0b01`, which is reserved; the addressing layout is unknown.
    ApsReservedDeliveryMode,
    /// Zigbee APS frame type `0b11` (inter-PAN), which this crate does not decode.
    ApsUnsupportedFrameType,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "input truncated",
            Self::ReservedFrameVersion => "reserved IEEE 802.15.4 frame version",
            Self::ReservedAddressingMode => "reserved IEEE 802.15.4 addressing mode",
            Self::UnsupportedFrameLayout => "IEEE 802.15.4 frame type layout not decoded",
            Self::TooManyInformationElements => "too many header information elements",
            Self::MalformedInformationElement => "malformed information element descriptor",
            Self::NwkReservedFrameType => "reserved Zigbee NWK frame type",
            Self::ApsReservedDeliveryMode => "reserved Zigbee APS delivery mode",
            Self::ApsUnsupportedFrameType => "Zigbee APS inter-PAN frame type not decoded",
        })
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_is_non_empty_for_every_variant() {
        let all = [
            Error::Truncated,
            Error::ReservedFrameVersion,
            Error::ReservedAddressingMode,
            Error::UnsupportedFrameLayout,
            Error::TooManyInformationElements,
            Error::MalformedInformationElement,
            Error::NwkReservedFrameType,
            Error::ApsReservedDeliveryMode,
            Error::ApsUnsupportedFrameType,
        ];
        for e in all {
            assert!(!e.to_string().is_empty());
        }
    }
}
