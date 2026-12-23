//! Lines and values, read in the way of miniupnpd.

/// The program reads at most this many bytes at once. The rest of a longer line is
/// a line of its own.
const PIECE: usize = 1023;

/// A blank in the sense of C.
pub(crate) const fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

pub(crate) fn trim_start(mut text: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = text {
        if !is_blank(*first) {
            break;
        }
        text = rest;
    }
    text
}

pub(crate) fn trim_end(mut text: &[u8]) -> &[u8] {
    while let [rest @ .., last] = text {
        if !is_blank(*last) {
            break;
        }
        text = rest;
    }
    text
}

/// What the program takes for one line.
#[derive(Clone, Copy)]
pub(crate) struct Piece<'a> {
    /// Line in the file, counted from 1.
    pub(crate) line: u32,
    /// Without blanks at the start, and mostly without those at the end.
    pub(crate) text: &'a [u8],
    /// The piece does not begin at the start of the line.
    pub(crate) is_rest: bool,
}

pub(crate) struct Pieces<'a> {
    rest: &'a [u8],
    line: u32,
    is_rest: bool,
}

impl<'a> Pieces<'a> {
    pub(crate) const fn new(text: &'a [u8]) -> Self {
        Self {
            rest: text,
            line: 1,
            is_rest: false,
        }
    }
}

impl<'a> Iterator for Pieces<'a> {
    type Item = Piece<'a>;

    fn next(&mut self) -> Option<Piece<'a>> {
        if self.rest.is_empty() {
            return None;
        }
        let window = self.rest.get(..PIECE).unwrap_or(self.rest);
        let line_break = window.iter().position(|byte| *byte == b'\n');
        // Not more than the window has.
        let size = line_break.map_or(window.len(), |at| at + 1);
        let (raw, rest) = self.rest.split_at(size);
        let piece = Piece {
            line: self.line,
            text: visible(raw),
            is_rest: self.is_rest,
        };
        self.rest = rest;
        self.is_rest = line_break.is_none();
        if line_break.is_some() {
            self.line = self.line.saturating_add(1);
        }
        Some(piece)
    }
}

/// The part before a zero byte. Blanks at the end go only if there is a line break
/// and no zero byte.
fn visible(raw: &[u8]) -> &[u8] {
    let text = match raw.iter().position(|byte| *byte == 0) {
        Some(end) => raw.get(..end).unwrap_or(raw),
        None if raw.ends_with(b"\n") => trim_end(raw),
        None => raw,
    };
    trim_start(text)
}

/// Lines of the file that have a character which is invisible, changes the
/// direction of the text or controls a terminal, or a zero byte.
pub(crate) fn misleading_lines(text: &[u8]) -> impl Iterator<Item = u32> + '_ {
    text.split_inclusive(|byte| *byte == b'\n')
        .enumerate()
        .filter(|(_, line)| misleads(line))
        .map(|(index, _)| u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1))
}

fn misleads(line: &[u8]) -> bool {
    // A carriage return is harmless only before a line break.
    let line = line
        .strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line);
    (0..line.len()).any(|start| line.get(start..).is_some_and(starts_misleading))
}

fn starts_misleading(rest: &[u8]) -> bool {
    matches!(
        rest,
        // Control characters without the tab.
        [0x00..=0x08 | 0x0A..=0x1F | 0x7F, ..]
            // U+0080 to U+009F, no-break space, soft hyphen.
            | [0xC2, 0x80..=0xA0 | 0xAD, ..]
            // U+061C.
            | [0xD8, 0x9C, ..]
            // U+200B to U+200F, U+2028 to U+202F, U+2060 to U+206F.
            | [0xE2, 0x80, 0x8B..=0x8F | 0xA8..=0xAF, ..]
            | [0xE2, 0x81, 0xA0..=0xAF, ..]
            // U+FEFF, also at the start of the file.
            | [0xEF, 0xBB, 0xBF, ..]
    )
}

/// Whether the text begins like UTF-16.
pub(crate) fn is_utf16(text: &[u8]) -> bool {
    match text {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => true,
        [a, 0, b, 0, ..] | [0, a, 0, b, ..] => *a != 0 && *b != 0,
        _ => false,
    }
}

/// A value in the view of `atoi`.
#[derive(Clone, Copy)]
pub(crate) struct Number {
    /// 0 if there is no number at the start.
    pub(crate) value: i64,
    /// Nothing but the number is there.
    pub(crate) is_whole: bool,
}

pub(crate) fn number(text: &[u8]) -> Number {
    let (is_negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let size = digits.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let value = digits.iter().take(size).fold(0_i64, |value, byte| {
        value
            .saturating_mul(10)
            .saturating_add(i64::from(byte.saturating_sub(b'0')))
    });
    Number {
        value: if is_negative { -value } else { value },
        is_whole: size > 0 && size == digits.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn pieces(text: &[u8]) -> Vec<(u32, &[u8])> {
        Pieces::new(text)
            .map(|piece| (piece.line, piece.text))
            .collect()
    }

    #[test]
    fn lines() {
        let expected: [(u32, &[u8]); 3] = [(1, b"a = b"), (2, b""), (3, b"c")];
        assert_eq!(pieces(b"\t a = b \r\n\nc"), expected);
        // The last line has no line break, so its blanks stay.
        let expected: [(u32, &[u8]); 1] = [(1, b"a=yes \r")];
        assert_eq!(pieces(b" a=yes \r"), expected);
        assert!(pieces(b"").is_empty());
    }

    #[test]
    fn zero_bytes() {
        let expected: [(u32, &[u8]); 2] = [(1, b"a "), (2, b"c")];
        assert_eq!(pieces(b"a \0b\nc\n"), expected);
    }

    #[test]
    fn long_lines() {
        let mut text = vec![b'#'; 1023];
        text.extend_from_slice(b"port=5\nb\n");
        let found: Vec<_> = Pieces::new(&text)
            .map(|piece| (piece.line, piece.text.len(), piece.is_rest))
            .collect();
        assert_eq!(found, [(1, 1023, false), (1, 6, true), (2, 1, false)]);
        // 1022 characters and the line break still fit.
        let mut text = vec![b'#'; 1022];
        text.push(b'\n');
        assert_eq!(Pieces::new(&text).count(), 1);
    }

    #[test]
    fn characters() {
        let found = |text: &str| misleading_lines(text.as_bytes()).collect::<Vec<_>>();
        assert!(found("a\tb\r\nc\n\u{E4}\n").is_empty());
        assert_eq!(found("\u{FEFF}a\nb\0c\nd\re\n\u{202E}\nf\u{A0}\ng\r"), [1, 2, 3, 4, 5, 6]);
        assert!(is_utf16(b"a\0b\0") && is_utf16(b"\0a\0b") && is_utf16(b"\xFF\xFE"));
        assert!(!is_utf16(b"ab") && !is_utf16(b"\0\0\0\0") && !is_utf16(b""));
    }

    #[test]
    fn numbers() {
        let read = |text: &str| {
            let number = number(text.as_bytes());
            (number.value, number.is_whole)
        };
        assert_eq!(read("600"), (600, true));
        assert_eq!(read("-1"), (-1, true));
        assert_eq!(read("600 # x"), (600, false));
        assert_eq!(read("yes"), (0, false));
        assert_eq!(read(""), (0, false));
        assert_eq!(read("99999999999999999999"), (i64::MAX, true));
    }
}
