//! Error type for trees that cannot be read at all.

use core::fmt;

/// A block of the flattened device tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Block {
    /// Structure block: nodes and properties.
    Structure,
    /// Strings block: property names.
    Strings,
}

impl fmt::Display for Block {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Structure => "structure block",
            Self::Strings => "strings block",
        })
    }
}

/// Reasons why a device tree cannot be read.
///
/// Later defects, inside the structure block, are findings and not errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the header, the structure block or the strings block does.
    Truncated {
        /// Bytes required.
        needed: usize,
        /// Bytes supplied.
        available: usize,
    },
    /// The input does not start with the device tree magic `0xd00dfeed`.
    BadMagic,
    /// Only trees of version 16 and 17 and trees compatible with them are supported.
    UnsupportedVersion {
        /// Version of the tree.
        version: u32,
        /// Lowest version it claims to be compatible with.
        last_compatible: u32,
    },
    /// The total size is smaller than the header or larger than `i32::MAX`, which libfdt refuses.
    BadTotalSize(u32),
    /// A block does not lie between the header and the total size.
    BlockOutOfBounds(Block),
    /// The structure block does not start at a multiple of four.
    Misaligned,
    /// The structure block has no root node.
    NoRootNode,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(f, "input truncated: need {needed} bytes, have {available}")
            }
            Self::BadMagic => f.write_str("not a flattened device tree (bad magic)"),
            Self::UnsupportedVersion { version, last_compatible } => write!(
                f,
                "unsupported device tree version {version} (compatible with {last_compatible})"
            ),
            Self::BadTotalSize(size) => write!(f, "impossible total size {size}"),
            Self::BlockOutOfBounds(block) => write!(f, "{block} outside the device tree"),
            Self::Misaligned => f.write_str("structure block not aligned to four bytes"),
            Self::NoRootNode => f.write_str("device tree without a root node"),
        }
    }
}

impl core::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_names_the_problem() {
        let error = Error::Truncated { needed: 40, available: 3 };
        assert_eq!(error.to_string(), "input truncated: need 40 bytes, have 3");
        assert_eq!(
            Error::BlockOutOfBounds(Block::Strings).to_string(),
            "strings block outside the device tree"
        );
    }
}
