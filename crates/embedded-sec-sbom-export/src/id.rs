//! SPDX element identifiers.

use core::fmt::{self, Write};

use crate::check::not_blank;
use crate::{ErrorKind, Field};

/// An SPDX element identifier, `SPDXRef-` plus the sanitised form of a
/// component id (SPDX 2.3 clause 7.2).
///
/// Each character other than an ASCII letter, an ASCII digit, `.` or `-`
/// becomes one `-`. Two values are equal when their sanitised forms are equal,
/// so `a_b` and `a-b` compare equal.
///
/// ```rust
/// use embedded_sec_sbom_export::SpdxId;
///
/// let id = SpdxId::new("heapless@0.8.0").unwrap();
/// assert_eq!(id.to_string(), "SPDXRef-heapless-0.8.0");
/// assert_eq!(id, SpdxId::new("heapless 0.8.0").unwrap());
/// ```
#[derive(Debug, Clone, Copy)]
pub struct SpdxId<'a> {
    raw: &'a str,
}

impl<'a> SpdxId<'a> {
    /// Creates the identifier for a component id.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Blank`] for a blank id, and [`ErrorKind::ReservedId`] if
    /// the result would be `SPDXRef-DOCUMENT`, which names the document itself.
    pub fn new(raw: &'a str) -> Result<Self, ErrorKind> {
        not_blank(raw, Field::Id)?;
        let id = Self { raw };
        if id.sanitized().eq("DOCUMENT".chars()) {
            return Err(ErrorKind::ReservedId);
        }
        Ok(id)
    }

    fn sanitized(self) -> impl Iterator<Item = char> + 'a {
        self.raw.chars().map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-') {
                c
            } else {
                '-'
            }
        })
    }
}

impl PartialEq for SpdxId<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.sanitized().eq(other.sanitized())
    }
}

impl Eq for SpdxId<'_> {}

impl fmt::Display for SpdxId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SPDXRef-")?;
        for c in self.sanitized() {
            f.write_char(c)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn sanitises_one_character_at_a_time() {
        for (raw, expected) in [
            ("abc-1.2", "SPDXRef-abc-1.2"),
            ("a_b@1+c", "SPDXRef-a-b-1-c"),
            ("caf\u{e9}", "SPDXRef-caf-"),
            ("a\nSPDXID: x", "SPDXRef-a-SPDXID--x"),
            ("SPDXRef-a", "SPDXRef-SPDXRef-a"),
        ] {
            assert_eq!(SpdxId::new(raw).unwrap().to_string(), expected);
        }
    }

    #[test]
    fn rejects_blank_and_reserved() {
        assert_eq!(SpdxId::new(" "), Err(ErrorKind::Blank(Field::Id)));
        assert_eq!(SpdxId::new("DOCUMENT"), Err(ErrorKind::ReservedId));
        assert!(SpdxId::new("document").is_ok());
        assert!(SpdxId::new("DOCUMENT-1").is_ok());
    }

    #[test]
    fn equality_uses_the_sanitised_form() {
        assert_eq!(SpdxId::new("a_b"), SpdxId::new("a-b"));
        assert_ne!(SpdxId::new("a-b"), SpdxId::new("A-b"));
        assert_ne!(SpdxId::new("a"), SpdxId::new("a-"));
    }
}
