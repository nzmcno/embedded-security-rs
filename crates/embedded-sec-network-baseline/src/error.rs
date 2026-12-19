use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The baseline lists more hosts than the monitor's host capacity `H`.
    TooManyBaselineHosts {
        /// Monitor capacity (`H`).
        capacity: usize,
        /// Number of hosts in the baseline.
        configured: usize,
    },
    /// A new-host rate limit was configured with a zero-length window.
    InvalidRateWindow,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyBaselineHosts {
                capacity,
                configured,
            } => write!(
                f,
                "baseline lists {configured} hosts but the monitor tracks at most {capacity}"
            ),
            Self::InvalidRateWindow => f.write_str("new-host rate window must be non-zero"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::Error;
    use std::string::ToString;

    #[test]
    fn display_includes_numbers() {
        let msg = Error::TooManyBaselineHosts {
            capacity: 4,
            configured: 9,
        }
        .to_string();
        assert!(msg.contains('4'));
        assert!(msg.contains('9'));
        assert!(!Error::InvalidRateWindow.to_string().is_empty());
    }
}
