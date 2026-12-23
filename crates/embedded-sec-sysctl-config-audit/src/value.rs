//! Values: numbers and paths.

use crate::finding::ValueProblem;

/// A number, and whether it was written in hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Number {
    pub(crate) value: i64,
    pub(crate) is_hex: bool,
}

/// Blanks around names and values.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | 0x0B | 0x0C)
}

/// Removes blanks at both ends.
pub(crate) fn trim(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// Reads a value that consists of one number.
pub(crate) fn parse_number(text: &[u8]) -> Result<Number, ValueProblem> {
    let (first, last) = match (text.first(), text.last()) {
        (Some(first), Some(last)) => (*first, *last),
        _ => return Err(ValueProblem::Empty),
    };
    if matches!(first, b'"' | b'\'') || matches!(last, b'"' | b'\'') {
        return Err(ValueProblem::Quoted);
    }
    if text.iter().any(|byte| matches!(byte, b'#' | b';')) {
        return Err(ValueProblem::CommentBehind);
    }
    if text.iter().any(|&byte| is_blank(byte) || byte == b',') {
        return Err(ValueProblem::SeveralParts);
    }

    let (is_negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        _ => (false, text),
    };
    let (size, is_hex) = match digits {
        [b'0', b'x' | b'X', rest @ ..] => (parse_digits(rest, 16)?, true),
        // With a zero in front it can be read as octal or decimal.
        [b'0', rest @ ..] if !rest.is_empty() => {
            let decimal = parse_digits(rest, 10)?;
            if parse_digits(rest, 8) != Ok(decimal) {
                return Err(ValueProblem::LeadingZero);
            }
            (decimal, false)
        }
        _ => (parse_digits(digits, 10)?, false),
    };
    Ok(Number {
        // `size` is not negative, so this cannot overflow.
        value: if is_negative { -size } else { size },
        is_hex,
    })
}

fn parse_digits(text: &[u8], radix: u32) -> Result<i64, ValueProblem> {
    if text.is_empty() {
        return Err(ValueProblem::NotANumber);
    }
    let mut number = Some(0i64);
    for &byte in text {
        let digit = char::from(byte)
            .to_digit(radix)
            .ok_or(ValueProblem::NotANumber)?;
        number = number
            .and_then(|number| number.checked_mul(i64::from(radix)))
            .and_then(|number| number.checked_add(i64::from(digit)));
    }
    number.ok_or(ValueProblem::OutOfRange)
}

/// Whether a path is absolute and has no part that hides where it leads.
pub(crate) fn is_plain_path(path: &[u8]) -> bool {
    let Some(rest) = path.strip_prefix(b"/") else {
        return false;
    };
    path.iter().all(|&byte| byte.is_ascii_graphic() && byte != b'%')
        && rest
            .split(|&byte| byte == b'/')
            .all(|part| !matches!(part, b"" | b"." | b".."))
}

/// Whether usually every user can write in the directory of the path.
pub(crate) fn is_in_writable_place(path: &[u8]) -> bool {
    const PLACES: [&str; 8] = [
        "/tmp/",
        "/var/tmp/",
        "/usr/tmp/",
        "/dev/shm/",
        "/dev/mqueue/",
        "/run/shm/",
        "/run/lock/",
        "/var/lock/",
    ];
    PLACES.iter().any(|place| path.starts_with(place.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(text: &str) -> Result<i64, ValueProblem> {
        parse_number(text.as_bytes()).map(|number| number.value)
    }

    #[test]
    fn numbers() {
        for (text, value) in [
            ("0", 0),
            ("1", 1),
            ("-1", -1),
            ("-0", 0),
            ("65536", 65_536),
            ("9223372036854775807", i64::MAX),
            // The same in octal and decimal.
            ("00", 0),
            ("01", 1),
            ("007", 7),
            ("0x0", 0),
            ("0xB0", 176),
            ("0X1f", 31),
        ] {
            assert_eq!(number(text), Ok(value), "{text}");
        }
        assert_eq!(parse_number(b"0x1").map(|number| number.is_hex), Ok(true));
        assert_eq!(parse_number(b"01").map(|number| number.is_hex), Ok(false));
    }

    #[test]
    fn what_is_not_a_number() {
        for (text, problem) in [
            ("", ValueProblem::Empty),
            ("\"1\"", ValueProblem::Quoted),
            ("'1'", ValueProblem::Quoted),
            ("\"", ValueProblem::Quoted),
            ("1 # on", ValueProblem::CommentBehind),
            ("1;", ValueProblem::CommentBehind),
            ("1 0", ValueProblem::SeveralParts),
            ("1\t0", ValueProblem::SeveralParts),
            ("1,2", ValueProblem::SeveralParts),
            ("010", ValueProblem::LeadingZero),
            ("08", ValueProblem::LeadingZero),
            ("yes", ValueProblem::NotANumber),
            ("+1", ValueProblem::NotANumber),
            ("-", ValueProblem::NotANumber),
            ("--1", ValueProblem::NotANumber),
            ("0x", ValueProblem::NotANumber),
            ("1.0", ValueProblem::NotANumber),
            ("9223372036854775808", ValueProblem::OutOfRange),
        ] {
            assert_eq!(number(text), Err(problem), "{text:?}");
        }
    }

    #[test]
    fn blanks() {
        assert_eq!(trim(b" \ta b\r"), b"a b");
        assert_eq!(trim(b" \t "), b"");
        assert_eq!(trim(b""), b"");
    }

    #[test]
    fn paths() {
        for path in ["/sbin/modprobe", "/a", "/usr/lib/systemd/systemd-coredump"] {
            assert!(is_plain_path(path.as_bytes()), "{path}");
        }
        for path in [
            "", "/", "sbin/modprobe", "/etc/../tmp/x", "//tmp/x", "/./tmp/x", "/sbin/mod probe", "/%e",
            "/sbin/",
        ] {
            assert!(!is_plain_path(path.as_bytes()), "{path}");
        }
        assert!(is_in_writable_place(b"/tmp/x"));
        assert!(is_in_writable_place(b"/dev/shm/a/b"));
        assert!(!is_in_writable_place(b"/tmpx/x"));
        assert!(!is_in_writable_place(b"/usr/bin/tmp/x"));
    }
}
