//! Lines of a key file, told apart by the rules of GLib.

/// What a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Line<'a> {
    /// Empty, or a comment.
    Empty,
    /// `[name]`
    Section(&'a [u8]),
    /// `name = value`. Blanks at the end of the value are part of it.
    Setting(&'a [u8], &'a [u8]),
    /// `name[language] = value`
    Translation,
    /// None of them. GLib refuses the whole file.
    Broken,
}

/// The lines with their numbers, counted from 1.
pub(crate) fn lines(text: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    text.split_inclusive(|byte| *byte == b'\n')
        .enumerate()
        .map(|(index, line)| {
            let number = u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
            // A carriage return belongs to the line break only if a line feed follows.
            let line = match line.strip_suffix(b"\n") {
                Some(line) => line.strip_suffix(b"\r").unwrap_or(line),
                None => line,
            };
            (number, line)
        })
}

/// The first line because of which GLib refuses the file.
pub(crate) fn first_broken_line(text: &[u8]) -> Option<u32> {
    let mut first_section: Option<&[u8]> = None;
    let mut is_in_first = false;
    for (number, line) in lines(text) {
        match read_line(line) {
            Line::Empty => {}
            Line::Section(name) => {
                is_in_first = *first_section.get_or_insert(name) == name;
            }
            // Only the first section of a file can name its encoding.
            Line::Setting(b"Encoding", value)
                if is_in_first && !value.eq_ignore_ascii_case(b"UTF-8") =>
            {
                return Some(number);
            }
            Line::Setting(..) | Line::Translation if first_section.is_some() => {}
            Line::Setting(..) | Line::Translation | Line::Broken => return Some(number),
        }
    }
    None
}

pub(crate) fn read_line(line: &[u8]) -> Line<'_> {
    // For GLib, a NUL byte ends the line.
    let line = line.split(|byte| *byte == 0).next().unwrap_or_default();
    let line = line.trim_ascii_start();
    match line.split_first() {
        None | Some((b'#', _)) => Line::Empty,
        Some((b'[', rest)) => read_section(rest),
        Some(_) => read_setting(line),
    }
}

/// `rest` is what follows the opening bracket.
fn read_section(rest: &[u8]) -> Line<'_> {
    let mut parts = rest.splitn(2, |byte| *byte == b']');
    let (Some(name), Some(tail)) = (parts.next(), parts.next()) else {
        return Line::Broken;
    };
    let is_name = !name.is_empty()
        && !name
            .iter()
            .any(|byte| *byte == b'[' || byte.is_ascii_control());
    // GLib does not notice stray bytes from the middle of UTF-8 characters here.
    let is_end = tail
        .iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | 0x80..=0xBF));
    if is_name && is_end {
        Line::Section(name)
    } else {
        Line::Broken
    }
}

fn read_setting(line: &[u8]) -> Line<'_> {
    let mut parts = line.splitn(2, |byte| *byte == b'=');
    let (Some(name), Some(value)) = (parts.next(), parts.next()) else {
        return Line::Broken;
    };
    let name = name.trim_ascii_end();
    let mut pieces = name.splitn(2, |byte| *byte == b'[');
    let base = pieces.next().unwrap_or_default();
    if base.is_empty() || base.contains(&b']') {
        return Line::Broken;
    }
    let is_language = |byte: &u8| {
        byte.is_ascii_alphanumeric()
            || !byte.is_ascii()
            || matches!(byte, b'-' | b'_' | b'.' | b'@')
    };
    match pieces.next().map(|language| language.strip_suffix(b"]")) {
        // Empty brackets belong to the name.
        None | Some(Some([])) => Line::Setting(name, value.trim_ascii_start()),
        Some(Some(language)) if language.iter().all(is_language) && !base.ends_with(b" ") => {
            Line::Translation
        }
        Some(_) => Line::Broken,
    }
}

/// `true` if the line can look different from what is read: control characters,
/// blanks other than space and tab, invisible characters, text direction, or no
/// valid UTF-8.
pub(crate) fn is_misleading(line: &[u8]) -> bool {
    let Ok(line) = core::str::from_utf8(line) else {
        return true;
    };
    line.chars().any(|character| match character {
        ' ' | '\t' => false,
        '\u{AD}'
        | '\u{61C}'
        | '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2069}'
        | '\u{FEFF}' => true,
        _ => character.is_control() || character.is_whitespace(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn setting<'a>(name: &'a str, value: &'a str) -> Line<'a> {
        Line::Setting(name.as_bytes(), value.as_bytes())
    }

    #[test]
    fn line_breaks() {
        let found: Vec<_> = lines(b"a\r\n\nb\r\r\nc\r").collect();
        let expected: [(u32, &[u8]); 4] = [(1, b"a"), (2, b""), (3, b"b\r"), (4, b"c\r")];
        assert_eq!(found, expected);
        assert_eq!(lines(b"").count(), 0);
        assert_eq!(lines(b"a\n").count(), 1);
    }

    #[test]
    fn kinds_of_lines() {
        for (line, expected) in [
            ("", Line::Empty),
            (" \t", Line::Empty),
            ("  # Privacy = off", Line::Empty),
            ("[General]", Line::Section(b"General")),
            ("  [General] \t", Line::Section(b"General")),
            ("[ General ]", Line::Section(b" General ")),
            ("[]", Line::Broken),
            ("[General", Line::Broken),
            ("[a[b]", Line::Broken),
            ("[a]]", Line::Broken),
            ("[General] # text", Line::Broken),
            ("[a\tb]", Line::Broken),
            ("[a]=b", Line::Broken),
            ("Privacy=off", setting("Privacy", "off")),
            (" Privacy \t=  off # x ", setting("Privacy", "off # x ")),
            ("a=b=c", setting("a", "b=c")),
            ("a=", setting("a", "")),
            ("a=b\0c", setting("a", "b")),
            ("a\0=b", Line::Broken),
            ("; text", Line::Broken),
            ("Privacy", Line::Broken),
            ("Privacy off", Line::Broken),
            ("=off", Line::Broken),
            ("a[de]=b", Line::Translation),
            ("a[de_DE.UTF-8@euro]=b", Line::Translation),
            ("a[]=b", setting("a[]", "b")),
            ("a[d e]=b", Line::Broken),
            ("a [de]=b", Line::Broken),
            ("a[de]x=b", Line::Broken),
            ("a]=b", Line::Broken),
            ("a]b[de]=c", Line::Broken),
        ] {
            assert_eq!(read_line(line.as_bytes()), expected, "{line:?}");
        }
        assert_eq!(read_line(b"[a]\x80 \xBF"), Line::Section(b"a"));
        assert_eq!(read_line(b"[a]\xC3\xA4"), Line::Broken);
    }

    #[test]
    fn broken_lines() {
        for (text, expected) in [
            ("", None),
            ("# a\n\n[General]\na=b\n", None),
            ("a=b\n[General]\n", Some(1)),
            ("\na[de]=b\n", Some(2)),
            ("[General]\na=b\n\nx\ny\n", Some(4)),
            ("[General]\nEncoding=utf-8\n", None),
            ("[General]\nEncoding=UTF-8 \n", Some(2)),
            ("[General]\nEncoding=\n", Some(2)),
            ("[General]\nencoding=x\n", None),
            ("[General]\n[LE]\nEncoding=x\n", None),
            ("[General]\n[LE]\n[General]\nEncoding=x\n", Some(4)),
            ("\u{FEFF}# text\n[General]\n", Some(1)),
            ("\u{FEFF}[General]\n", Some(1)),
            // The name before the equals sign is no comment for GLib.
            ("\u{FEFF}# a=b\n[General]\n", Some(1)),
        ] {
            assert_eq!(first_broken_line(text.as_bytes()), expected, "{text:?}");
        }
        assert_eq!(first_broken_line(b"\xFF\xFE[\0G\0]\0\n\0"), Some(1));
    }

    #[test]
    fn misleading_characters() {
        for line in [
            "a\rb", "\0", "\x1b[2K", "a\u{85}", "\u{A0}", "\u{202F}", "\u{200B}", "\u{202E}",
            "\u{FEFF}",
        ] {
            assert!(is_misleading(line.as_bytes()), "{line:?}");
        }
        assert!(is_misleading(b"\xFF"));
        for line in ["", "a\tb c", "\u{E4}\u{4E2D}"] {
            assert!(!is_misleading(line.as_bytes()), "{line:?}");
        }
    }
}
