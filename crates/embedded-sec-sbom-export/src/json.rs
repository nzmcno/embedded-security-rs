//! JSON strings (RFC 8259 section 7).

use core::fmt::{self, Write};

/// Writes `value` as a quoted JSON string.
pub(crate) fn write_string<W: Write + ?Sized>(out: &mut W, value: &str) -> fmt::Result {
    out.write_char('"')?;
    let mut rest = value;
    // Only ASCII bytes match, so every split is at a character boundary.
    while let Some(index) = rest
        .bytes()
        .position(|b| b < 0x20 || b == b'"' || b == b'\\')
    {
        let (plain, tail) = rest.split_at_checked(index).ok_or(fmt::Error)?;
        out.write_str(plain)?;
        let mut tail = tail.chars();
        match tail.next() {
            Some('"') => out.write_str("\\\"")?,
            Some('\\') => out.write_str("\\\\")?,
            Some('\n') => out.write_str("\\n")?,
            Some('\r') => out.write_str("\\r")?,
            Some('\t') => out.write_str("\\t")?,
            Some(c) => write!(out, "\\u{:04x}", u32::from(c))?,
            None => {}
        }
        rest = tail.as_str();
    }
    out.write_str(rest)?;
    out.write_char('"')
}

/// Writes ASCII letters in lower case and everything else unchanged.
pub(crate) fn write_lowercase<W: Write + ?Sized>(out: &mut W, value: &str) -> fmt::Result {
    value
        .chars()
        .try_for_each(|c| out.write_char(c.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    fn escaped(value: &str) -> String {
        let mut out = String::new();
        write_string(&mut out, value).unwrap();
        out
    }

    #[test]
    fn escapes_quotes_backslashes_and_controls() {
        assert_eq!(escaped(""), r#""""#);
        assert_eq!(escaped("plain"), r#""plain""#);
        assert_eq!(escaped(r#"a"b\c"#), r#""a\"b\\c""#);
        assert_eq!(escaped("\n\r\t"), r#""\n\r\t""#);
        assert_eq!(escaped("\0\u{8}\u{1f}x"), r#""\u0000\u0008\u001fx""#);
        assert_eq!(escaped("\"\""), r#""\"\"""#);
    }

    #[test]
    fn other_characters_are_unchanged() {
        assert_eq!(escaped("\u{7f}\u{e9}\u{6c34}\u{1f980}"), "\"\u{7f}\u{e9}\u{6c34}\u{1f980}\"");
        assert_eq!(escaped("\u{e9}\"\u{6c34}"), "\"\u{e9}\\\"\u{6c34}\"");
    }

    #[test]
    fn lowercase() {
        let mut out = String::new();
        write_lowercase(&mut out, "AbC-09").unwrap();
        assert_eq!(out, "abc-09");
    }
}
