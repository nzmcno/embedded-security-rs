use core::fmt;

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// An SSID longer than 32 octets was supplied.
    SsidTooLong {
        /// Supplied length in octets.
        len: usize,
    },
    /// A BSSID slice was not exactly 6 octets long.
    InvalidBssidLength {
        /// Supplied length in octets.
        len: usize,
    },
    /// The inventory is full and the eviction policy did not make room.
    InventoryFull,
    /// A mask asked to clear more than 48 bits.
    InvalidMaskBits(u8),
    /// The MAC implementation rejected the pseudonymisation key (only produced
    /// with the `pseudonymize` feature; not expected for HMAC).
    KeyRejected,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SsidTooLong { len } => write!(f, "ssid of {len} octets exceeds 32"),
            Self::InvalidBssidLength { len } => {
                write!(f, "bssid must be 6 octets, got {len}")
            }
            Self::InventoryFull => f.write_str("inventory full"),
            Self::InvalidMaskBits(bits) => write!(f, "mask of {bits} bits exceeds 48"),
            Self::KeyRejected => f.write_str("pseudonymisation key rejected"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_messages() {
        assert_eq!(
            Error::SsidTooLong { len: 33 }.to_string(),
            "ssid of 33 octets exceeds 32"
        );
        assert_eq!(
            Error::InvalidBssidLength { len: 5 }.to_string(),
            "bssid must be 6 octets, got 5"
        );
        assert_eq!(Error::InventoryFull.to_string(), "inventory full");
        assert_eq!(
            Error::InvalidMaskBits(49).to_string(),
            "mask of 49 bits exceeds 48"
        );
    }
}
