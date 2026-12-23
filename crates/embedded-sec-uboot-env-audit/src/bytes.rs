//! Small helpers for byte strings. Nothing here panics or allocates.

/// Position of `needle`, compared without regard to ASCII case. `None` for an empty needle.
pub(crate) fn find_ignore_case(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    hay.windows(needle.len())
        .position(|window| window.eq_ignore_ascii_case(needle))
}

pub(crate) fn contains_ignore_case(hay: &[u8], needle: &[u8]) -> bool {
    find_ignore_case(hay, needle).is_some()
}

pub(crate) fn starts_with_ignore_case(hay: &[u8], prefix: &[u8]) -> bool {
    hay.get(..prefix.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(prefix))
}

/// Split at the first `separator`. The separator belongs to neither part.
pub(crate) fn split_once(data: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = data.iter().position(|&byte| byte == separator)?;
    let (before, rest) = data.split_at(at);
    Some((before, rest.get(1..).unwrap_or(&[])))
}

/// Words of a list: runs of letters, digits and underscores.
pub(crate) fn list_words(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split(|&byte| !(byte.is_ascii_alphanumeric() || byte == b'_'))
        .filter(|word| !word.is_empty())
}

/// U-Boot's documented reading of a boolean: true if it starts with 1, y, Y, t or T.
pub(crate) fn is_yes(value: &[u8]) -> bool {
    matches!(value.first(), Some(b'1' | b'y' | b'Y' | b't' | b'T'))
}

/// A boolean "no", judged by the first letters: 0, n, f, or "of" as in "off", in any case.
pub(crate) fn is_no(value: &[u8]) -> bool {
    match value {
        [b'0' | b'n' | b'N' | b'f' | b'F', ..] => true,
        [b'o' | b'O', b'f' | b'F', ..] => true,
        _ => false,
    }
}

/// A whole decimal number with an optional minus sign and at most nine digits.
pub(crate) fn parse_integer(value: &[u8]) -> Option<i32> {
    let (negative, digits) = match value.split_first() {
        Some((b'-', rest)) => (true, rest),
        _ => (false, value),
    };
    if digits.is_empty() || digits.len() > 9 {
        return None;
    }
    let mut number = 0i32;
    for &digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        number = number
            .checked_mul(10)?
            .checked_add(i32::from(digit - b'0'))?;
    }
    Some(if negative { -number } else { number })
}

/// The number in a kernel parameter: decimal, `0x` for hexadecimal, or a leading 0 for octal.
/// `None` if the text is no such number, or needs more than 32 bits.
pub(crate) fn kernel_number(value: &[u8]) -> Option<u32> {
    let (radix, digits) = match value {
        [b'0', b'x' | b'X', hex @ ..] => (16, hex),
        [b'0', octal @ ..] if !octal.is_empty() => (8, octal),
        _ => (10, value),
    };
    if digits.is_empty() {
        return None;
    }
    let mut number = 0u32;
    for &byte in digits {
        let digit = char::from(byte).to_digit(radix)?;
        number = number.checked_mul(radix)?.checked_add(digit)?;
    }
    Some(number)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn searches_ignore_case() {
        assert_eq!(find_ignore_case(b"xxAbC", b"abc"), Some(2));
        assert_eq!(find_ignore_case(b"ab", b"abc"), None);
        assert_eq!(find_ignore_case(b"ab", b""), None);
        assert!(contains_ignore_case(b"MyPassWord", b"passw"));
        assert!(starts_with_ignore_case(b"Warning: x", b"warning"));
        assert!(!starts_with_ignore_case(b"War", b"warning"));
    }

    #[test]
    fn split_once_takes_the_first_separator() {
        assert_eq!(split_once(b"a=b=c", b'='), Some((&b"a"[..], &b"b=c"[..])));
        assert_eq!(split_once(b"a=", b'='), Some((&b"a"[..], &b""[..])));
        assert_eq!(split_once(b"a", b'='), None);
    }

    #[test]
    fn list_words_split_at_anything_else() {
        let words: Vec<&[u8]> = list_words(b"'usb0, mmc1  pxe'").collect();
        assert_eq!(words, [&b"usb0"[..], &b"mmc1"[..], &b"pxe"[..]]);
    }

    #[test]
    fn integers_are_strict() {
        assert_eq!(parse_integer(b"0"), Some(0));
        assert_eq!(parse_integer(b"-2"), Some(-2));
        assert_eq!(parse_integer(b"999999999"), Some(999_999_999));
        for bad in [&b""[..], b"-", b"+1", b" 1", b"1 ", b"3s", b"0x3", b"1234567890"] {
            assert_eq!(parse_integer(bad), None);
        }
    }

    #[test]
    fn kernel_numbers() {
        for zero in [&b"0"[..], b"00", b"0x0", b"0X00"] {
            assert_eq!(kernel_number(zero), Some(0));
        }
        for (text, number) in [
            ("1", 1),
            ("10", 10),
            ("010", 8),
            ("0x10", 16),
            ("0x1fF", 511),
            ("4294967295", u32::MAX),
        ] {
            assert_eq!(kernel_number(text.as_bytes()), Some(number), "{text}");
        }
        for bad in [&b""[..], b"no", b"-1", b"+1", b"08", b"0x", b"0x1g", b"4294967296"] {
            assert_eq!(kernel_number(bad), None);
        }
    }

    #[test]
    fn yes_by_first_letter() {
        for yes in [&b"yes"[..], b"1", b"true", b"Y", b"T"] {
            assert!(is_yes(yes));
        }
        for other in [&b""[..], b"no", b"0", b"on"] {
            assert!(!is_yes(other));
        }
        for no in [&b"0"[..], b"n", b"No", b"false", b"OFF"] {
            assert!(is_no(no));
        }
        for other in [&b""[..], b"on", b"o", b"1", b"yes"] {
            assert!(!is_no(other));
        }
    }
}
