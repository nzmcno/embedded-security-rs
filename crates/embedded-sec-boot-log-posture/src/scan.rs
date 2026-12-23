//! Small checked scanners over byte slices.

/// Reads 1..=10 leading decimal digits that fit a `u32`.
pub(crate) fn take_dec(input: &[u8]) -> Option<(u32, &[u8])> {
    let digits = input.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits == 0 || digits > 10 {
        return None;
    }
    let (number, rest) = input.split_at_checked(digits)?;
    let mut value: u32 = 0;
    for &b in number {
        value = value
            .checked_mul(10)?
            .checked_add(u32::from(b.wrapping_sub(b'0')))?;
    }
    Some((value, rest))
}

/// Reads 1..=8 leading hexadecimal digits.
pub(crate) fn take_hex(input: &[u8]) -> Option<(u32, &[u8])> {
    let digits = input.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 || digits > 8 {
        return None;
    }
    let (number, rest) = input.split_at_checked(digits)?;
    let mut value: u32 = 0;
    for &b in number {
        let nibble = char::from(b).to_digit(16)?;
        value = (value << 4) | nibble;
    }
    Some((value, rest))
}

/// The whole input is one decimal number.
pub(crate) fn whole_dec(input: &[u8]) -> Option<u32> {
    match take_dec(input)? {
        (value, []) => Some(value),
        _ => None,
    }
}

/// The whole input is one hexadecimal number.
pub(crate) fn whole_hex(input: &[u8]) -> Option<u32> {
    match take_hex(input)? {
        (value, []) => Some(value),
        _ => None,
    }
}

/// The whole input is a hexadecimal number of exactly `width` digits.
pub(crate) fn fixed_hex(input: &[u8], width: usize) -> Option<u32> {
    if input.len() == width {
        whole_hex(input)
    } else {
        None
    }
}

/// Splits off the last space-separated token: `(before the space, token)`.
pub(crate) fn last_token(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let space = input.iter().rposition(|b| *b == b' ')?;
    let (head, tail) = input.split_at_checked(space)?;
    let token = tail.get(1..)?;
    if token.is_empty() {
        None
    } else {
        Some((head, token))
    }
}

/// Value of a `Key:   value` message: prefix removed, surrounding whitespace trimmed,
/// `None` when empty.
pub(crate) fn field<'a>(message: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let value = message.strip_prefix(key)?.trim_ascii();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_limits() {
        assert_eq!(take_dec(b"0 x"), Some((0, &b" x"[..])));
        assert_eq!(whole_dec(b"4294967295"), Some(u32::MAX));
        assert_eq!(whole_dec(b"4294967296"), None);
        assert_eq!(whole_dec(b"00000000001"), None);
        assert_eq!(whole_dec(b""), None);
        assert_eq!(whole_dec(b"-1"), None);
        assert_eq!(whole_dec(b"1x"), None);
    }

    #[test]
    fn hexadecimal_limits() {
        assert_eq!(take_hex(b"1f)"), Some((0x1F, &b")"[..])));
        assert_eq!(whole_hex(b"FFFFffff"), Some(u32::MAX));
        assert_eq!(whole_hex(b"100000000"), None);
        assert_eq!(whole_hex(b"g"), None);
        assert_eq!(fixed_hex(b"0a", 2), Some(10));
        assert_eq!(fixed_hex(b"a", 2), None);
    }

    #[test]
    fn tokens_and_fields() {
        assert_eq!(last_token(b"a b"), Some((&b"a"[..], &b"b"[..])));
        assert_eq!(last_token(b"a "), None);
        assert_eq!(last_token(b"a"), None);
        assert_eq!(field(b"Key:   v w ", b"Key:"), Some(&b"v w"[..]));
        assert_eq!(field(b"Key:  ", b"Key:"), None);
        assert_eq!(field(b"Other: v", b"Key:"), None);
    }
}
