//! Error type for decoding the ELF file header.

use core::fmt;

/// Errors returned when the ELF file header itself cannot be decoded.
///
/// Everything beyond the file header (program/section header tables, string tables,
/// symbol tables) is decoded leniently: problems there become [`crate::Finding`]s rather
/// than errors, so a partially malformed file can still be analysed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Input is shorter than `e_ident` or than the class's file header.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes available.
        available: usize,
    },
    /// The first four bytes are not `7F 45 4C 46` (`\x7FELF`).
    BadMagic,
    /// `e_ident[EI_CLASS]` is neither `ELFCLASS32` (1) nor `ELFCLASS64` (2).
    InvalidClass(u8),
    /// `e_ident[EI_DATA]` is neither `ELFDATA2LSB` (1) nor `ELFDATA2MSB` (2).
    InvalidEncoding(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: need {needed} bytes, have {available}")
            }
            Self::BadMagic => f.write_str("not an ELF file (bad magic)"),
            Self::InvalidClass(c) => write!(f, "invalid ELF class {c}"),
            Self::InvalidEncoding(d) => write!(f, "invalid ELF data encoding {d}"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_is_lowercase_and_informative() {
        let e = Error::Truncated { needed: 52, available: 10 };
        assert_eq!(e.to_string(), "input truncated: need 52 bytes, have 10");
        assert_eq!(Error::BadMagic.to_string(), "not an ELF file (bad magic)");
        assert_eq!(Error::InvalidClass(7).to_string(), "invalid ELF class 7");
        assert_eq!(Error::InvalidEncoding(0).to_string(), "invalid ELF data encoding 0");
    }
}
