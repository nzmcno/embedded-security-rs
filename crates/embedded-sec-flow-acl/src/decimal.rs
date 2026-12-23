//! Strict decimal parsing shared by prefixes, ports and protocol numbers.

/// Parses 1..=5 ASCII digits without sign or leading zeros (`"0"` allowed) into a
/// `u16`; `None` for anything else, including values above 65535.
pub(crate) fn parse_u16(text: &str) -> Option<u16> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
        return None;
    }
    let mut value: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        // At most five digits: value <= 99_999, no overflow.
        value = value * 10 + u32::from(b - b'0');
    }
    u16::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::parse_u16;

    #[test]
    fn accepts_canonical_decimal() {
        assert_eq!(parse_u16("0"), Some(0));
        assert_eq!(parse_u16("7"), Some(7));
        assert_eq!(parse_u16("65535"), Some(65535));
    }

    #[test]
    fn rejects_everything_else() {
        for bad in [
            "", "00", "01", "65536", "99999", "100000", "+1", "-1", " 1", "1 ", "0x1", "1e1",
            // ARABIC-INDIC DIGIT ONE: numeric, but not an ASCII digit.
            "\u{0661}",
        ] {
            assert_eq!(parse_u16(bad), None, "{bad:?}");
        }
    }
}
