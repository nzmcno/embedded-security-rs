//! Names and strings of the input, and what is searched in each line of it.

use crate::finding::{Finding, FindingKind, Report, Severity};

/// How a piece of text is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Style {
    /// Without quotes.
    Bare,
    /// One or more strings of libconfig, with what stands between them.
    Libconfig,
    /// One string of JSON.
    Json,
}

/// A name or a string as it stands in the input. The escapes are replaced only
/// while it is read, so it needs no memory of its own.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    raw: &'a [u8],
    style: Style,
}

impl<'a> Text<'a> {
    pub(crate) const fn new(raw: &'a [u8], style: Style) -> Self {
        Self { raw, style }
    }

    pub(crate) const fn bytes(self) -> Bytes<'a> {
        Bytes {
            rest: self.raw,
            style: self.style,
            is_inside: false,
            pending: [0; 4],
            pending_from: 4,
        }
    }

    pub(crate) fn is_empty(self) -> bool {
        self.bytes().next().is_none()
    }

    pub(crate) fn is(self, text: &str) -> bool {
        self.bytes().eq(text.bytes())
    }

    pub(crate) fn is_one_of(self, texts: &[&str]) -> bool {
        texts.iter().any(|text| self.is(text))
    }

    pub(crate) fn is_same_as(self, other: Text<'_>) -> bool {
        self.bytes().eq(other.bytes())
    }

    pub(crate) fn starts_with(self, prefix: &str) -> bool {
        self.bytes().take(prefix.len()).eq(prefix.bytes())
    }

    /// `true` if a build system should have replaced a part of it.
    pub(crate) fn is_placeholder(self) -> bool {
        self.starts_with("$swupdate_") || self.has_pair(b'@')
    }

    /// `true` if `byte` stands twice in a row.
    fn has_pair(self, byte: u8) -> bool {
        let mut previous = None;
        self.bytes().any(|next| {
            let is_pair = next == byte && previous == Some(byte);
            previous = Some(next);
            is_pair
        })
    }

    /// The number of bytes if all of them are hexadecimal digits.
    pub(crate) fn hex_digits(self) -> Option<usize> {
        self.bytes().try_fold(0usize, |count, byte| {
            byte.is_ascii_hexdigit().then(|| count.saturating_add(1))
        })
    }

    /// `true` if a string has an escape that the format does not define.
    pub(crate) fn has_unknown_escape(self) -> bool {
        if self.style == Style::Bare {
            return false;
        }
        let mut bytes = self.bytes();
        loop {
            // Only a backslash inside of a string is one.
            if bytes.is_inside && bytes.rest.starts_with(b"\\") {
                let after = bytes.rest.get(1..).unwrap_or_default();
                if escape(after, self.style).is_none() {
                    return true;
                }
            }
            if !bytes.step() {
                return false;
            }
        }
    }
}

/// The bytes of a text with the escapes replaced.
#[derive(Clone)]
pub(crate) struct Bytes<'a> {
    rest: &'a [u8],
    style: Style,
    is_inside: bool,
    /// The rest of a character that was written as an escape, at the end.
    pending: [u8; 4],
    pending_from: usize,
}

impl Bytes<'_> {
    /// Reads one element of the input. What it stands for is in `pending`.
    /// `false` at the end.
    fn step(&mut self) -> bool {
        let Some((first, after)) = self.rest.split_first() else {
            return false;
        };
        let mut used = 1;
        if self.style == Style::Bare {
            self.push(char_bytes(*first));
        } else if !self.is_inside {
            // Between two strings: white space and comments.
            self.is_inside = *first == b'"';
            used = comment_length(self.rest).unwrap_or(1).max(1);
        } else if *first == b'"' {
            self.is_inside = false;
        } else if *first == b'\\' {
            if let Some((length, bytes)) = escape(after, self.style) {
                used += length;
                self.push(bytes);
            } else {
                self.push(char_bytes(*first));
            }
        } else {
            self.push(char_bytes(*first));
        }
        self.rest = self.rest.get(used..).unwrap_or_default();
        true
    }

    fn push(&mut self, (length, bytes): (usize, [u8; 4])) {
        // The bytes stand at the end of the array.
        self.pending = bytes;
        self.pending_from = 4usize.saturating_sub(length);
    }
}

impl Iterator for Bytes<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            if let Some(byte) = self.pending.get(self.pending_from) {
                self.pending_from += 1;
                return Some(*byte);
            }
            if !self.step() {
                return None;
            }
        }
    }
}

/// A single byte in the form that [`Bytes::push`] takes.
const fn char_bytes(byte: u8) -> (usize, [u8; 4]) {
    (1, [0, 0, 0, byte])
}

/// Length of an escape without its backslash, and what it stands for. `None` if
/// the format does not define it.
fn escape(after: &[u8], style: Style) -> Option<(usize, (usize, [u8; 4]))> {
    let (first, rest) = after.split_first()?;
    let byte = match (*first, style) {
        (b'"' | b'\\', _) => *first,
        (b'n', _) => b'\n',
        (b'r', _) => b'\r',
        (b't', _) => b'\t',
        (b'f', _) => 0x0C,
        (b'b', _) => 0x08,
        (b'a', Style::Libconfig) => 0x07,
        (b'v', Style::Libconfig) => 0x0B,
        (b'/', Style::Json) => b'/',
        (b'x', Style::Libconfig) => {
            let code = hex(rest.get(..2)?)?;
            return Some((3, char_bytes(u8::try_from(code).ok()?)));
        }
        (b'u', Style::Json) => {
            // Half of a pair becomes a replacement character. Characters outside
            // of ASCII matter only for comparing names.
            let code = hex(rest.get(..4)?)?;
            let character = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
            let mut bytes = [0; 4];
            let length = character.encode_utf8(&mut bytes).len();
            bytes.rotate_left(length);
            return Some((5, (length, bytes)));
        }
        _ => return None,
    };
    Some((1, char_bytes(byte)))
}

/// At most eight digits.
fn hex(digits: &[u8]) -> Option<u32> {
    digits.iter().try_fold(0u32, |number, digit| {
        let digit = char::from(*digit).to_digit(16)?;
        number.checked_mul(16)?.checked_add(digit)
    })
}

/// Length of the comment at the start of `text`, without the end of the line.
/// `None` if there is none, or if it has no end.
pub(crate) fn comment_length(text: &[u8]) -> Option<usize> {
    if text.starts_with(b"#") || text.starts_with(b"//") {
        let end = text.iter().position(|byte| *byte == b'\n');
        return Some(end.unwrap_or(text.len()));
    }
    let inner = text.strip_prefix(b"/*")?;
    let end = inner.windows(2).position(|window| window == b"*/")?;
    end.checked_add(4)
}

/// Looks at the whole input and at each line of it. The result is the text to
/// read, or `None` if it is in no format that this crate knows.
pub(crate) fn inspect<'a>(text: &'a [u8], report: &mut Report<'_>) -> Option<&'a [u8]> {
    let is_utf16 = text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF");
    // Encrypted or compressed data, or UTF-16 without a mark.
    let is_binary = text.contains(&0);
    let without_mark = text.strip_prefix(b"\xEF\xBB\xBF");
    let content = without_mark.unwrap_or(text);
    let is_xml = content.trim_ascii_start().starts_with(b"<");
    if is_utf16 || is_binary || is_xml {
        report(Finding::new(Severity::High, FindingKind::FormatUnknown, 0));
        return None;
    }
    if without_mark.is_some() {
        report(Finding::new(Severity::High, FindingKind::ByteOrderMark, 1));
    }
    let mut number = 0u32;
    for line in content.split(|byte| *byte == b'\n') {
        number = number.saturating_add(1);
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        for (is_found, kind) in [
            (is_misleading(line), FindingKind::MisleadingCharacter),
            (has_pin(line), FindingKind::PinInText),
            (has_url_password(line), FindingKind::PasswordInUrl),
        ] {
            if is_found {
                report(Finding::new(Severity::Medium, kind, number));
            }
        }
    }
    Some(content)
}

/// `true` if the line can look different from what is read: a control character
/// other than tab, a Unicode line separator, or a text direction character.
fn is_misleading(line: &[u8]) -> bool {
    let mut rest = line;
    while let Some((first, after)) = rest.split_first() {
        let is_misleading = match *first {
            b'\t' => false,
            0..=0x1F | 0x7F => true,
            // U+0080 to U+009F
            0xC2 => matches!(after, [0x80..=0x9F, ..]),
            // U+061C
            0xD8 => matches!(after, [0x9C, ..]),
            // U+200E, U+200F, U+2028 to U+202E; U+2066 to U+2069
            0xE2 => matches!(
                after,
                [0x80, 0x8E | 0x8F | 0xA8..=0xAE, ..] | [0x81, 0xA6..=0xA9, ..]
            ),
            _ => false,
        };
        if is_misleading {
            return true;
        }
        rest = after;
    }
    false
}

/// `true` if a PKCS#11 URI (RFC 7512) in the line contains a PIN.
fn has_pin(line: &[u8]) -> bool {
    const NAME: &[u8] = b"pin-value=";
    line.windows(NAME.len() + 1).any(|window| {
        window.split_last().is_some_and(|(next, name)| {
            name.eq_ignore_ascii_case(NAME)
                && !matches!(next, b'&' | b';' | b'"' | b' ' | b'\t' | b'\r')
        })
    })
}

/// `true` if a URL in the line contains a user name with a password.
fn has_url_password(line: &[u8]) -> bool {
    let mut rest = line;
    while let Some(start) = rest.windows(3).position(|window| window == b"://") {
        rest = rest.get(start + 3..).unwrap_or_default();
        let end = rest
            .iter()
            .position(|byte| matches!(byte, b'/' | b'?' | b'#' | b'"' | b' ' | b'\t'))
            .unwrap_or(rest.len());
        let authority = rest.get(..end).unwrap_or_default();
        let Some(at) = authority.iter().rposition(|byte| *byte == b'@') else {
            continue;
        };
        let user = authority.get(..at).unwrap_or_default();
        let colon = user.iter().position(|byte| *byte == b':');
        if colon.is_some_and(|colon| colon + 1 < user.len()) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn read(raw: &str, style: Style) -> String {
        String::from_utf8(Text::new(raw.as_bytes(), style).bytes().collect()).unwrap()
    }

    #[test]
    fn strings_of_libconfig() {
        for (raw, expected) in [
            (r#""""#, ""),
            (r#""a b""#, "a b"),
            (r#""a" "b""#, "ab"),
            ("\"a\" // \"x\"\n /* \"y\" */ # \"z\"\n \"b\"", "ab"),
            (r#""a//b" "/*c*/""#, "a//b/*c*/"),
            (r#""\\\"\n\t\r""#, "\\\"\n\t\r"),
            (r#""\x73ha256""#, "sha256"),
            (r#""\x7g""#, r"\x7g"),
            (r#""\q""#, r"\q"),
            (r#""\u0041""#, r"\u0041"),
        ] {
            assert_eq!(read(raw, Style::Libconfig), expected, "{raw}");
        }
    }

    #[test]
    fn strings_of_json() {
        for (raw, expected) in [
            (r#""\u0073ha256""#, "sha256"),
            (r#""\u00e4\/""#, "\u{E4}/"),
            (r#""\u20AC""#, "\u{20AC}"),
            (r#""\ud800""#, "\u{FFFD}"),
            (r#""\x73""#, r"\x73"),
        ] {
            assert_eq!(read(raw, Style::Json), expected, "{raw}");
        }
        assert_eq!(read(r"a\n", Style::Bare), r"a\n");
    }

    #[test]
    fn unknown_escapes() {
        for (raw, style, expected) in [
            (r#""a\nb""#, Style::Libconfig, false),
            (r#""\x41""#, Style::Libconfig, false),
            (r#""\x4""#, Style::Libconfig, true),
            (r#""\.""#, Style::Libconfig, true),
            (r#""\\.""#, Style::Libconfig, false),
            (r#""a" "\d""#, Style::Libconfig, true),
            ("\"a\" #\\d\n \"b\"", Style::Libconfig, false),
            (r#""\a""#, Style::Libconfig, false),
            (r#""\a""#, Style::Json, true),
            (r#""\/""#, Style::Json, false),
            (r#""\/""#, Style::Libconfig, true),
            (r"\q", Style::Bare, false),
        ] {
            let text = Text::new(raw.as_bytes(), style);
            assert_eq!(text.has_unknown_escape(), expected, "{raw}");
        }
    }

    #[test]
    fn comparisons() {
        let text = Text::new(br#""\x53ha256""#, Style::Libconfig);
        assert!(text.is("Sha256") && !text.is("Sha25") && !text.is("Sha2567"));
        assert!(!text.is("sha256"));
        assert!(text.starts_with("Sha") && !text.starts_with("Sha256+"));
        assert!(text.is_same_as(Text::new(b"Sha256", Style::Bare)));
        assert!(Text::new(b"\"\" \"\"", Style::Libconfig).is_empty());
        let digits = |raw: &'static str| Text::new(raw.as_bytes(), Style::Bare).hex_digits();
        assert_eq!(digits("09afAF"), Some(6));
        assert_eq!(digits("09g"), None);
        assert_eq!(digits(""), Some(0));
    }

    #[test]
    fn placeholders() {
        let is = |raw: &'static str| Text::new(raw.as_bytes(), Style::Bare).is_placeholder();
        assert!(is("@@VERSION@@") && is("a-@@X@@") && is("$swupdate_get_sha256(a.ext4)"));
        assert!(!is("a@b") && !is("a@b@c") && !is("$HOME") && !is(""));
    }

    #[test]
    fn comments() {
        for (text, expected) in [
            ("# a\nb", Some(3)),
            ("//", Some(2)),
            ("/**/x", Some(4)),
            ("/* a\n */", Some(8)),
            ("/*/", None),
            ("/* a", None),
            ("/ a", None),
            ("a # b", None),
            ("", None),
        ] {
            assert_eq!(comment_length(text.as_bytes()), expected, "{text:?}");
        }
    }

    fn inspected(text: &[u8]) -> (Vec<(FindingKind, Option<u32>)>, Option<usize>) {
        let mut kinds = Vec::new();
        let rest = inspect(text, &mut |finding| kinds.push((finding.kind, finding.line)));
        (kinds, rest.map(<[u8]>::len))
    }

    #[test]
    fn encodings() {
        let unknown = [(FindingKind::FormatUnknown, None)];
        for text in [&b"\xFF\xFEa"[..], b"\xFE\xFFa", b"a\0", b" \n<?xml", b"\xEF\xBB\xBF<a>"] {
            let (kinds, rest) = inspected(text);
            assert_eq!(kinds, unknown);
            assert_eq!(rest, None);
        }
        let (kinds, rest) = inspected(b"\xEF\xBB\xBFa");
        assert_eq!(kinds, [(FindingKind::ByteOrderMark, Some(1))]);
        assert_eq!(rest, Some(1));
        assert_eq!(inspected(b"").1, Some(0));
    }

    #[test]
    fn misleading_characters() {
        for line in ["a\rb", "\x1b[2K", "a\u{85}", "\u{61C}", "\u{202E}", "\u{2069}"] {
            assert!(is_misleading(line.as_bytes()), "{line:?}");
        }
        for line in ["", "a\tb", "\u{A0}", "\u{61B}", "\u{200D}", "\u{202F}", "\u{E4}"] {
            assert!(!is_misleading(line.as_bytes()), "{line:?}");
        }
        // The end of a line may have a carriage return.
        assert_eq!(inspected(b"a\r\nb\r\r\n").0.len(), 1);
    }

    #[test]
    fn secrets() {
        for line in ["pkcs11:object=k?pin-value=1", "# PIN-Value=x"] {
            assert!(has_pin(line.as_bytes()), "{line:?}");
        }
        for line in ["", "pin-value=", "\"x?pin-value=\"", "pin-source=/etc/pin"] {
            assert!(!has_pin(line.as_bytes()), "{line:?}");
        }
        for line in ["https://u:p@example.com/", "a://b/ c://u:p@d", "x=http://u:p@q@h"] {
            assert!(has_url_password(line.as_bytes()), "{line:?}");
        }
        for line in [
            "",
            "://",
            "https://example.com:8080/a@b",
            "\"https://example.com:80\"; # a@b",
            "https://u@example.com",
            "https://u:@example.com",
            "u:p@example.com",
        ] {
            assert!(!has_url_password(line.as_bytes()), "{line:?}");
        }
    }
}
