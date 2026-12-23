//! Escaped output of bytes a peer controls.

use core::fmt::{self, Write as _};

/// Untrusted bytes with an escaping [`Display`](fmt::Display).
///
/// Printable US-ASCII is written as it is, a backslash as `\\`, every other
/// byte as `\xNN`. Terminal control sequences and line breaks therefore cannot
/// reach a terminal or a log. The output has at most four times as many bytes
/// as the input.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Printable<'a>(&'a [u8]);

impl<'a> Printable<'a> {
    /// Wraps `bytes`.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    /// The bytes as received.
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.0
    }

    /// `true` if there are no bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Display for Printable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &byte in self.0 {
            match byte {
                b'\\' => f.write_str("\\\\")?,
                b' '..=b'~' => f.write_char(char::from(byte))?,
                _ => write!(f, "\\x{byte:02x}")?,
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Printable<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{self}\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::ToString;

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(Printable::new(b"Example_1.0 ~").to_string(), "Example_1.0 ~");
        assert!(Printable::new(b"").to_string().is_empty());
    }

    #[test]
    fn controls_and_high_bytes_are_escaped() {
        let text = Printable::new(b"a\x1b[31m\r\n\x7f\xc3\\");
        assert_eq!(text.to_string(), r"a\x1b[31m\x0d\x0a\x7f\xc3\\");
        assert_eq!(format!("{:?}", Printable::new(b"\n")), r#""\x0a""#);
    }
}
