use core::fmt;

use crate::element_id::ElementId;

/// Framing errors returned by the [`Elements`](crate::Elements) iterator.
///
/// After yielding an error the iterator is fused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    /// Exactly one octet remained where a two-octet element header was
    /// expected.
    TruncatedHeader {
        /// Byte offset of the incomplete header within the IE region.
        offset: usize,
        /// Element ID octet that was present.
        id: ElementId,
    },
    /// The element's Length octet exceeds the remaining input.
    TruncatedBody {
        /// Byte offset of the element header within the IE region.
        offset: usize,
        /// Element ID of the truncated element.
        id: ElementId,
        /// Length declared by the element header.
        declared: u8,
        /// Octets actually available after the header (always < `declared`).
        available: u8,
    },
    /// The configured maximum number of elements was reached before the
    /// end of the input.
    ElementLimit {
        /// The limit that was reached.
        limit: u16,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { offset, id } => {
                write!(f, "truncated header of {id} at offset {offset}")
            }
            Self::TruncatedBody {
                offset,
                id,
                declared,
                available,
            } => write!(
                f,
                "{id} at offset {offset} declares {declared} octets but only {available} remain"
            ),
            Self::ElementLimit { limit } => write!(f, "element limit of {limit} reached"),
        }
    }
}

impl core::error::Error for Error {}
