//! Field checks shared by the writers.

use crate::{Checksum, ErrorKind, Field};

pub(crate) fn not_blank(value: &str, field: Field) -> Result<(), ErrorKind> {
    if value.trim().is_empty() {
        return Err(ErrorKind::Blank(field));
    }
    Ok(())
}

/// Accepts a value that stays on one line of a tag-value document.
///
/// SPDX does not define which characters end a line, so everything that a
/// common reader might split on counts as a line break.
pub(crate) fn single_line(value: &str, field: Field) -> Result<(), ErrorKind> {
    not_blank(value, field)?;
    for c in value.chars() {
        match c {
            '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}'..='\u{1e}' | '\u{85}' | '\u{2028}'
            | '\u{2029}' => return Err(ErrorKind::LineBreak(field)),
            c if c.is_control() => return Err(ErrorKind::ControlCharacter(field)),
            _ => {}
        }
    }
    // A leading `<text>` would make a reader swallow the lines that follow.
    if has_text_delimiter(value) {
        return Err(ErrorKind::TextDelimiter(field));
    }
    Ok(())
}

/// Accepts a value that can be written between `<text>` and `</text>`.
pub(crate) fn delimited_text(value: &str, field: Field) -> Result<(), ErrorKind> {
    not_blank(value, field)?;
    if value
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err(ErrorKind::ControlCharacter(field));
    }
    // SPDX defines no escape for the closing delimiter. The SPDX Java reader
    // refuses the whole document if a later line of the text has a `<text>`.
    if has_text_delimiter(value) {
        return Err(ErrorKind::TextDelimiter(field));
    }
    Ok(())
}

fn has_text_delimiter(value: &str) -> bool {
    contains_ignore_ascii_case(value, "<text>") || contains_ignore_ascii_case(value, "</text>")
}

/// `needle` must not be empty.
fn contains_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .as_bytes()
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle.as_bytes()))
}

pub(crate) fn checksums(checksums: &[Checksum<'_>]) -> Result<(), ErrorKind> {
    for (index, checksum) in checksums.iter().enumerate() {
        let algorithm = checksum.algorithm;
        let actual = checksum.hex.len();
        if actual != algorithm.hex_len() {
            return Err(ErrorKind::HashLength { algorithm, actual });
        }
        if !checksum.hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ErrorKind::HashDigit(algorithm));
        }
        if checksums
            .iter()
            .take(index)
            .any(|earlier| earlier.algorithm == algorithm)
        {
            return Err(ErrorKind::DuplicateHash(algorithm));
        }
    }
    Ok(())
}

/// Checks the 8-4-4-4-12 shape only, not the version or variant bits.
pub(crate) fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// The shape of a valid RFC 3339 timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimestampForm {
    /// `YYYY-MM-DDThh:mm:ssZ`, the only form SPDX allows.
    UtcSeconds,
    /// Any other form: a fraction, a numeric offset, or both.
    Other,
}

/// Parses an RFC 3339 `date-time` with upper-case `T` and `Z`.
pub(crate) fn timestamp(value: &str) -> Option<TimestampForm> {
    let (head, tail) = value.as_bytes().split_first_chunk::<19>()?;
    let [y1, y2, y3, y4, b'-', mo1, mo2, b'-', d1, d2, b'T', h1, h2, b':', mi1, mi2, b':', s1, s2] =
        *head
    else {
        return None;
    };
    let year = decimal(&[y1, y2, y3, y4])?;
    let month = decimal(&[mo1, mo2])?;
    let day = decimal(&[d1, d2])?;
    let hour = decimal(&[h1, h2])?;
    let minute = decimal(&[mi1, mi2])?;
    let second = decimal(&[s1, s2])?;
    if day == 0 || day > days_in_month(year, month)? || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let (zone, has_fraction) = match tail.split_first() {
        Some((b'.', rest)) => {
            let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
            if digits == 0 {
                return None;
            }
            (rest.get(digits..)?, true)
        }
        _ => (tail, false),
    };
    let offset_minutes = match *zone {
        [b'Z'] => 0,
        [sign @ (b'+' | b'-'), oh1, oh2, b':', om1, om2] => {
            let hours = decimal(&[oh1, oh2])?;
            let minutes = decimal(&[om1, om2])?;
            if hours > 23 || minutes > 59 {
                return None;
            }
            let offset = i32::from(hours * 60 + minutes);
            if sign == b'-' {
                -offset
            } else {
                offset
            }
        }
        _ => return None,
    };
    // A leap second is inserted after 23:59:59 UTC.
    if second == 60 {
        let utc_minute = (i32::from(hour * 60 + minute) - offset_minutes).rem_euclid(24 * 60);
        if utc_minute != 23 * 60 + 59 {
            return None;
        }
    }

    if !has_fraction && zone == b"Z" {
        Some(TimestampForm::UtcSeconds)
    } else {
        Some(TimestampForm::Other)
    }
}

/// Reads up to four decimal digits.
fn decimal(digits: &[u8]) -> Option<u16> {
    digits.iter().try_fold(0u16, |value, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        value.checked_mul(10)?.checked_add(u16::from(b - b'0'))
    })
}

fn days_in_month(year: u16, month: u16) -> Option<u16> {
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 if leap => Some(29),
        2 => Some(28),
        _ => None,
    }
}

/// Checks that `value` has a URI scheme, something after it, and only
/// characters that RFC 3986 allows, without the `#` that SPDX forbids. The
/// structure after the scheme is not parsed.
pub(crate) fn is_document_namespace(value: &str) -> bool {
    let Some((scheme, mut rest)) = value
        .split_once(':')
        .map(|(scheme, rest)| (scheme.as_bytes(), rest.as_bytes()))
    else {
        return false;
    };
    let Some((first, others)) = scheme.split_first() else {
        return false;
    };
    let scheme_ok = first.is_ascii_alphabetic()
        && others
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok || rest.is_empty() {
        return false;
    }
    loop {
        rest = match rest {
            [] => return true,
            [b'%', high, low, tail @ ..]
                if high.is_ascii_hexdigit() && low.is_ascii_hexdigit() =>
            {
                tail
            }
            [b, tail @ ..] if is_uri_character(*b) => tail,
            _ => return false,
        };
    }
}

/// RFC 3986 `unreserved` and `reserved` characters except `#`.
fn is_uri_character(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HashAlgorithm;

    #[test]
    fn single_line_rejects_everything_a_reader_might_split_on() {
        let field = Field::Name;
        for c in [
            '\n', '\r', '\u{b}', '\u{c}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{85}', '\u{2028}',
            '\u{2029}',
        ] {
            let value = std::format!("a{c}b");
            assert_eq!(single_line(&value, field), Err(ErrorKind::LineBreak(field)), "{c:?}");
        }
        for c in ['\0', '\t', '\u{1b}', '\u{1f}', '\u{7f}', '\u{9b}'] {
            let value = std::format!("a{c}b");
            assert_eq!(
                single_line(&value, field),
                Err(ErrorKind::ControlCharacter(field)),
                "{c:?}"
            );
        }
        assert_eq!(single_line("caf\u{e9} \"x\" \\ : #", field), Ok(()));
    }

    #[test]
    fn single_line_rejects_blank_and_delimiters() {
        let field = Field::Version;
        assert_eq!(single_line("", field), Err(ErrorKind::Blank(field)));
        assert_eq!(single_line(" \u{a0} ", field), Err(ErrorKind::Blank(field)));
        for value in ["<text>", "a <TEXT> b", "a</text>", "</Text>x"] {
            assert_eq!(single_line(value, field), Err(ErrorKind::TextDelimiter(field)));
        }
        assert_eq!(single_line("<tex", field), Ok(()));
    }

    #[test]
    fn delimited_text_allows_lines_but_not_delimiters() {
        let field = Field::Description;
        assert_eq!(delimited_text("a\n\tb\r\nPackageName: c", field), Ok(()));
        assert_eq!(delimited_text("a</text", field), Ok(()));
        assert_eq!(delimited_text("a\nb <text>", field), Err(ErrorKind::TextDelimiter(field)));
        assert_eq!(delimited_text("a</text>b", field), Err(ErrorKind::TextDelimiter(field)));
        assert_eq!(delimited_text("a</TEXT>b", field), Err(ErrorKind::TextDelimiter(field)));
        assert_eq!(delimited_text("a\0b", field), Err(ErrorKind::ControlCharacter(field)));
        assert_eq!(delimited_text("\n\n", field), Err(ErrorKind::Blank(field)));
    }

    #[test]
    fn checksum_length_digits_and_duplicates() {
        let md5 = |hex| Checksum { algorithm: HashAlgorithm::Md5, hex };
        let good = "00112233445566778899aabbccddeeFF";
        assert_eq!(checksums(&[]), Ok(()));
        assert_eq!(checksums(&[md5(good)]), Ok(()));
        for hex in ["", "0", &good[1..], "00112233445566778899aabbccddeeff0"] {
            assert_eq!(
                checksums(&[md5(hex)]),
                Err(ErrorKind::HashLength { algorithm: HashAlgorithm::Md5, actual: hex.len() })
            );
        }
        assert_eq!(
            checksums(&[md5("0011223344556677 899aabbccddeeff")]),
            Err(ErrorKind::HashDigit(HashAlgorithm::Md5))
        );
        assert_eq!(
            checksums(&[md5(good), md5(good)]),
            Err(ErrorKind::DuplicateHash(HashAlgorithm::Md5))
        );
    }

    #[test]
    fn uuid_shape() {
        assert!(is_uuid("3e671687-395b-41f5-a30f-a58921a69b79"));
        assert!(is_uuid("3E671687-395B-41F5-A30F-A58921A69B79"));
        for bad in [
            "",
            "3e671687-395b-41f5-a30f-a58921a69b7",
            "3e671687-395b-41f5-a30f-a58921a69b790",
            "3e671687395b-41f5-a30f-a58921a69b790",
            "3e671687-395b-41f5-a30f-a58921a69b7g",
            "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        ] {
            assert!(!is_uuid(bad), "{bad}");
        }
    }

    #[test]
    fn timestamp_forms() {
        use TimestampForm::{Other, UtcSeconds};
        for (value, form) in [
            ("2026-12-23T00:00:00Z", UtcSeconds),
            ("2024-02-29T23:59:59Z", UtcSeconds),
            ("2000-02-29T12:00:00Z", UtcSeconds),
            ("2016-12-31T23:59:60Z", UtcSeconds),
            ("2026-12-23T00:00:00.5Z", Other),
            ("2026-12-23T00:00:00+00:00", Other),
            ("2026-12-23T00:00:00.123456789-23:59", Other),
            // 15:59:60 at -08:00 is 23:59:60 UTC.
            ("1990-12-31T15:59:60-08:00", Other),
        ] {
            assert_eq!(timestamp(value), Some(form), "{value}");
        }
    }

    #[test]
    fn invalid_timestamps() {
        for value in [
            "",
            "2026-12-23",
            "2026-12-23T00:00:00",
            "2026-12-23 00:00:00Z",
            "2026-12-23t00:00:00z",
            "2026-00-23T00:00:00Z",
            "2026-13-23T00:00:00Z",
            "2026-12-00T00:00:00Z",
            "2026-12-32T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-12-23T24:00:00Z",
            "2026-12-23T00:60:00Z",
            "2026-12-23T00:00:61Z",
            "2026-12-23T12:00:60Z",
            "2026-12-23T00:00:00.Z",
            "2026-12-23T00:00:00+24:00",
            "2026-12-23T00:00:00+0000",
            "2026-12-23T00:00:00Z\n",
            "2026-1\u{e9}-23T00:00:00Z",
        ] {
            assert_eq!(timestamp(value), None, "{value:?}");
        }
    }

    #[test]
    fn namespaces() {
        for good in [
            "https://example.com/spdx/a-1.0",
            "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "https://example.com/a%20b?c=d",
        ] {
            assert!(is_document_namespace(good), "{good}");
        }
        for bad in [
            "",
            "example.com/a",
            "https:",
            ":x",
            "1a:x",
            "https://example.com/a#b",
            "https://example.com/a b",
            "https://example.com/a\nCreated: x",
            "https://example.com/%2",
            "https://example.com/%zz",
            "https://example.com/caf\u{e9}",
        ] {
            assert!(!is_document_namespace(bad), "{bad:?}");
        }
    }
}
