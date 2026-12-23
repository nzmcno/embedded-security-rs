use core::fmt;

/// Why a binary endpoint list was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The input ended inside a field of fixed size.
    Truncated,
    /// A length below -1. Only -1 (null) is defined.
    NegativeLength,
    /// A length or an array count that the rest of the input cannot hold.
    LengthExceedsInput,
    /// More endpoints than [`DecodeLimits`](crate::DecodeLimits) allows.
    TooManyEndpoints,
    /// More user token policies in one endpoint than
    /// [`DecodeLimits`](crate::DecodeLimits) allows.
    TooManyTokens,
    /// More array elements in total than
    /// [`DecodeLimits`](crate::DecodeLimits) allows.
    WorkBudgetExceeded,
    /// Undefined bits are set in the mask of a localized text.
    ReservedBits,
    /// Octets are left after the last endpoint.
    TrailingData,
}

impl fmt::Display for DecodeErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Truncated => "input truncated",
            Self::NegativeLength => "length below -1",
            Self::LengthExceedsInput => "length exceeds the input",
            Self::TooManyEndpoints => "too many endpoints",
            Self::TooManyTokens => "too many user token policies",
            Self::WorkBudgetExceeded => "too many array elements in total",
            Self::ReservedBits => "undefined bits in a localized text",
            Self::TrailingData => "octets left after the last endpoint",
        })
    }
}

/// A rejected binary endpoint list. Holds positions only, no content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct DecodeError {
    /// The reason.
    pub kind: DecodeErrorKind,
    /// Where decoding stopped, in octets from the start of the input.
    pub offset: usize,
    /// Index of the endpoint in which it stopped. `None` before the first and
    /// after the last one.
    pub endpoint: Option<usize>,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at octet {}", self.kind, self.offset)?;
        if let Some(endpoint) = self.endpoint {
            write!(f, ", endpoint {endpoint}")?;
        }
        Ok(())
    }
}

impl core::error::Error for DecodeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_gives_reason_and_position() {
        let mut error = DecodeError {
            kind: DecodeErrorKind::Truncated,
            offset: 7,
            endpoint: Some(1),
        };
        assert_eq!(error.to_string(), "input truncated at octet 7, endpoint 1");
        error.endpoint = None;
        assert_eq!(error.to_string(), "input truncated at octet 7");
    }
}
