use core::fmt;

/// Bus-level failure other than a missing acknowledge, as reported by the
/// HAL. Mirrors the non-NACK variants of `embedded_hal::i2c::ErrorKind`
/// without depending on `embedded-hal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BusFault {
    /// Misplaced START/STOP or other bus error.
    Bus,
    /// Arbitration lost to another controller.
    ArbitrationLoss,
    /// Receive buffer overrun.
    Overrun,
    /// Any other HAL error, including error kinds unknown to this crate.
    Other,
}

impl fmt::Display for BusFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bus => "bus error",
            Self::ArbitrationLoss => "arbitration lost",
            Self::Overrun => "receive overrun",
            Self::Other => "other bus error",
        })
    }
}

/// Errors returned by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Address outside the 7-bit (0x00..=0x7F) or 10-bit (0x000..=0x3FF) range.
    InvalidAddress(u16),
    /// 7-bit address in a reserved range (0x00..=0x07, 0x78..=0x7F; UM10204 §3.1.12).
    ReservedAddress(u8),
    /// Identification values must be 1 to 4 bytes long.
    InvalidIdLength,
    /// The inventory is full; nothing was evicted.
    CapacityExhausted,
    /// No record exists for the given bus and address.
    NotFound,
    /// An allowlist contains the same address twice.
    DuplicateAddress(u8),
    /// An allowlist is longer than the number of non-reserved 7-bit addresses (112).
    AllowlistTooLong,
    /// The HAL reported a non-NACK error while probing `address`; the scan
    /// stopped and results recorded before it remain in the inventory.
    Bus {
        /// Probed 7-bit address.
        address: u8,
        /// Reported fault.
        fault: BusFault,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAddress(a) => write!(f, "invalid i2c address {a:#05x}"),
            Self::ReservedAddress(a) => write!(f, "reserved i2c address {a:#04x}"),
            Self::InvalidIdLength => f.write_str("identification must be 1 to 4 bytes"),
            Self::CapacityExhausted => f.write_str("inventory capacity exhausted"),
            Self::NotFound => f.write_str("no record for bus and address"),
            Self::DuplicateAddress(a) => write!(f, "duplicate allowlist address {a:#04x}"),
            Self::AllowlistTooLong => f.write_str("allowlist longer than 112 addresses"),
            Self::Bus { address, fault } => write!(f, "{fault} while probing {address:#04x}"),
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
        assert_eq!(Error::ReservedAddress(0x78).to_string(), "reserved i2c address 0x78");
        assert_eq!(Error::InvalidAddress(0x80).to_string(), "invalid i2c address 0x080");
        assert_eq!(
            Error::Bus {
                address: 0x48,
                fault: BusFault::ArbitrationLoss
            }
            .to_string(),
            "arbitration lost while probing 0x48"
        );
        assert_eq!(Error::DuplicateAddress(0x08).to_string(), "duplicate allowlist address 0x08");
    }
}
