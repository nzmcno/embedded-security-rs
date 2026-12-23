//! Line cleaning: ANSI escape removal, control bytes, length bound.

/// Longest cleaned line that is analysed, in bytes. A longer line is handled like a
/// truncated one. The longest message in the rule table is about 150 bytes.
pub const MAX_LINE: usize = 256;

const ESC: u8 = 0x1B;
/// Stands for an unprintable byte inside a line; no pattern contains it.
const PLACEHOLDER: u8 = 0;
/// Parameter bytes accepted in one escape sequence.
const MAX_ESCAPE_PARAMS: usize = 32;

/// One cleaned line.
pub(crate) struct CleanLine {
    buf: [u8; MAX_LINE],
    start: usize,
    end: usize,
    /// The input did not fit the buffer.
    pub(crate) cut: bool,
    /// At least one escape sequence was removed.
    pub(crate) escapes: bool,
    /// At least a quarter of the bytes were unprintable.
    pub(crate) noisy: bool,
}

impl CleanLine {
    pub(crate) fn new(line: &[u8]) -> Self {
        let mut buf = [0u8; MAX_LINE];
        let mut len = 0usize;
        let (mut cut, mut escapes) = (false, false);
        let (mut printable, mut unprintable) = (0usize, 0usize);
        let mut rest = line;
        while let Some((&b, tail)) = rest.split_first() {
            if b == ESC {
                escapes = true;
                rest = skip_escape(tail);
                continue;
            }
            rest = tail;
            let is_text = matches!(b, 0x20..=0x7E | b'\t');
            if is_text {
                printable = printable.saturating_add(1);
            } else if !matches!(b, b'\r' | b'\n') {
                unprintable = unprintable.saturating_add(1);
            }
            if !is_text && len == 0 {
                continue; // leading noise, common right after a reset
            }
            let Some(slot) = buf.get_mut(len) else {
                // Trailing line ends and padding are not a reason to call it cut.
                if is_text && b != b' ' {
                    cut = true;
                    break;
                }
                continue;
            };
            *slot = if is_text { b } else { PLACEHOLDER };
            len += 1;
        }
        let noisy = unprintable > 0
            && unprintable.saturating_mul(4) >= printable.saturating_add(unprintable);

        let written = buf.get(..len).unwrap_or(&[]);
        let mut end = written
            .iter()
            .rposition(|b| !matches!(*b, b' ' | b'\t' | PLACEHOLDER))
            .map_or(0, |last| last + 1);
        let mut start = written
            .iter()
            .position(|b| !matches!(*b, b' ' | b'\t'))
            .unwrap_or(0)
            .min(end);

        // Colour codes whose ESC byte was lost by a copy-and-paste or a filter.
        let visible = written.get(start..end).unwrap_or(&[]);
        let lead = orphan_colour_len(visible);
        if lead > 0 {
            escapes = true;
            start += lead;
        }
        let visible = written.get(start..end).unwrap_or(&[]);
        if visible.ends_with(b"[0m") {
            escapes = true;
            end -= 3;
        }
        Self {
            buf,
            start,
            end,
            cut,
            escapes,
            noisy,
        }
    }

    /// Cleaned text without surrounding blanks.
    pub(crate) fn text(&self) -> &[u8] {
        self.buf
            .get(self.start..self.end)
            .unwrap_or(&[])
            .trim_ascii()
    }
}

/// Input after the escape sequence whose ESC byte was just consumed.
///
/// CSI sequences (`ESC [` parameters, final byte) and two-byte sequences are removed.
/// Other forms are not emitted by ESP-IDF; only their first two bytes are dropped.
fn skip_escape(after_esc: &[u8]) -> &[u8] {
    match after_esc.split_first() {
        Some((b'[', body)) => {
            let params = body
                .iter()
                .take(MAX_ESCAPE_PARAMS)
                .take_while(|b| matches!(**b, 0x20..=0x3F))
                .count();
            let has_final = matches!(body.get(params), Some(0x40..=0x7E));
            body.get(params + usize::from(has_final)..).unwrap_or(&[])
        }
        Some((0x30..=0x7E, rest)) => rest,
        _ => after_esc,
    }
}

/// Length of a leading `[` digits and semicolons `m` sequence, or 0.
fn orphan_colour_len(text: &[u8]) -> usize {
    let Some(body) = text.strip_prefix(b"[") else {
        return 0;
    };
    let params = body
        .iter()
        .take(8)
        .take_while(|b| b.is_ascii_digit() || **b == b';')
        .count();
    if params > 0 && body.get(params) == Some(&b'm') {
        params + 2
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn cleaned(line: &[u8]) -> Vec<u8> {
        CleanLine::new(line).text().to_vec()
    }

    #[test]
    fn plain_and_empty_lines() {
        assert_eq!(cleaned(b""), b"");
        assert_eq!(cleaned(b"  \t "), b"");
        assert_eq!(cleaned(b"  a b \r\n"), b"a b");
        assert!(!CleanLine::new(b"\r\n").noisy);
    }

    #[test]
    fn strips_ansi_sequences() {
        let line = CleanLine::new(b"\x1b[0;32mI (1) t: m\x1b[0m\r");
        assert_eq!(line.text(), b"I (1) t: m");
        assert!(line.escapes && !line.noisy && !line.cut);
        assert_eq!(cleaned(b"\x1b[2J\x1b[Hx\x1b[1;31;40my"), b"xy");
        // Two-byte sequence, lone ESC, ESC at the end, unterminated CSI.
        assert_eq!(cleaned(b"\x1bcx"), b"x");
        assert_eq!(cleaned(b"x\x1b"), b"x");
        assert_eq!(cleaned(b"x\x1b["), b"x");
        assert_eq!(cleaned(b"x\x1b[0;3"), b"x");
    }

    #[test]
    fn strips_colour_codes_without_escape_byte() {
        let line = CleanLine::new(b"[0;33mW (2) t: m[0m");
        assert_eq!(line.text(), b"W (2) t: m");
        assert!(line.escapes);
        assert_eq!(cleaned(b"[tag] m"), b"[tag] m");
        assert_eq!(cleaned(b"[m"), b"[m");
        // The whole line is colour codes.
        assert_eq!(cleaned(b"[0m"), b"");
        assert_eq!(cleaned(b"[0m[0m"), b"");
    }

    #[test]
    fn leading_noise_is_dropped_and_inner_noise_blocks_matching() {
        let line = CleanLine::new(b"\x00\xffESP-ROM:esp32s3-20210327");
        assert_eq!(line.text(), b"ESP-ROM:esp32s3-20210327");
        assert!(!line.noisy);
        assert_eq!(cleaned(b"abcdefgh\x01ij"), b"abcdefgh\0ij");
    }

    #[test]
    fn noise_threshold_is_one_quarter() {
        assert!(CleanLine::new(b"\xffabc").noisy);
        assert!(!CleanLine::new(b"\xffabcd").noisy);
        assert!(CleanLine::new(b"\xff\xfe").noisy);
    }

    #[test]
    fn length_boundaries() {
        for (len, cut) in [
            (MAX_LINE - 1, false),
            (MAX_LINE, false),
            (MAX_LINE + 1, true),
        ] {
            let line = CleanLine::new(&std::vec![b'a'; len]);
            assert_eq!(line.cut, cut, "length {len}");
            assert_eq!(line.text().len(), len.min(MAX_LINE));
        }
        let mut padded = std::vec![b'a'; MAX_LINE];
        padded.extend_from_slice(b"  \r\n");
        assert!(!CleanLine::new(&padded).cut);
    }
}
