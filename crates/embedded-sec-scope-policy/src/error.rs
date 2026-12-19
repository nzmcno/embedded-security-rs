use core::fmt;

/// Errors from building or parsing scope data. Every ambiguity is an error
/// (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ScopeError {
    /// Missing, malformed or out-of-range prefix length.
    InvalidPrefix,
    /// Bits below the prefix are set (non-canonical network address).
    HostBitsSet,
    /// Malformed IP or MAC address text.
    InvalidAddress,
    /// Malformed DNS name.
    InvalidDnsName,
    /// SSID empty or longer than 32 octets.
    InvalidSsid,
    /// `not_before > not_after`.
    InvalidWindow,
    /// Engagement id empty, longer than 64 bytes or not printable ASCII.
    InvalidEngagementId,
    /// Two budgets for the same operation.
    DuplicateBudget,
    /// Rate limit with zero capacity or zero period.
    InvalidRateLimit,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidPrefix => "invalid prefix length",
            Self::HostBitsSet => "host bits set below prefix",
            Self::InvalidAddress => "invalid address",
            Self::InvalidDnsName => "invalid dns name",
            Self::InvalidSsid => "invalid ssid",
            Self::InvalidWindow => "validity window start is after its end",
            Self::InvalidEngagementId => "invalid engagement id",
            Self::DuplicateBudget => "duplicate operation budget",
            Self::InvalidRateLimit => "invalid rate limit",
        })
    }
}

impl core::error::Error for ScopeError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn messages() {
        assert_eq!(ScopeError::HostBitsSet.to_string(), "host bits set below prefix");
        assert_eq!(ScopeError::InvalidDnsName.to_string(), "invalid dns name");
    }
}
