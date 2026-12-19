//! `sha256sum`-compatible text lines: `<64 hex>  <name>\n`.
//!
//! Only the GNU coreutils *text-mode* line form with an unescaped name is
//! supported: 64 hexadecimal digits, exactly two spaces, a name that satisfies
//! [`is_valid_artifact_id`](crate::is_valid_artifact_id), and a terminating
//! LF. Binary-mode (` *name`), BSD-tagged (`SHA256 (name) = …`),
//! backslash-escaped names and CRLF line endings are rejected with a specific
//! [`ParseErrorKind`].

use core::fmt::{self, Write};

use crate::model::{digests_equal, HexDigest, SHA256_LEN};
use crate::text::{is_valid_artifact_id, MAX_ARTIFACT_ID_LEN};
use crate::{Error, Manifest, ParseError, ParseErrorKind};

/// Longest accepted line, excluding the terminating `\n`:
/// 64 hex digits + 2 spaces + [`MAX_ARTIFACT_ID_LEN`] = 194 bytes.
pub const MAX_LINE_LEN: usize = 2 * SHA256_LEN + 2 + MAX_ARTIFACT_ID_LEN;

impl<const N: usize> Manifest<'_, N> {
    /// Writes one `sha256sum` line per entry, in entry order, with lowercase
    /// hex digests. Artifact ids never need escaping (see the id policy).
    ///
    /// # Errors
    ///
    /// [`Error::Write`] if the sink fails.
    pub fn write_sha256sum<W: Write>(&self, w: &mut W) -> Result<(), Error> {
        for e in self.entries() {
            writeln!(w, "{}  {}", HexDigest(e.sha256()), e.id()).map_err(|_| Error::Write)?;
        }
        Ok(())
    }
}

/// Decodes exactly 64 hexadecimal characters (either case) into digest bytes.
#[must_use]
pub fn parse_sha256_hex(hex: &[u8]) -> Option<[u8; SHA256_LEN]> {
    if hex.len() != 2 * SHA256_LEN {
        return None;
    }
    let mut out = [0u8; SHA256_LEN];
    for (dst, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        let [hi, lo] = pair else {
            return None;
        };
        *dst = (hex_value(*hi)? << 4) | hex_value(*lo)?;
    }
    Some(out)
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// One parsed `sha256sum` line, borrowing the name from the input.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChecksumLine<'a> {
    line: u32,
    name: &'a str,
    sha256: [u8; SHA256_LEN],
}

impl<'a> ChecksumLine<'a> {
    /// 1-based line number.
    #[must_use]
    pub const fn line(&self) -> u32 {
        self.line
    }

    /// File name (satisfies the artifact-id policy).
    #[must_use]
    pub const fn name(&self) -> &'a str {
        self.name
    }

    /// Digest bytes.
    #[must_use]
    pub const fn sha256(&self) -> &[u8; SHA256_LEN] {
        &self.sha256
    }

    /// Constant-time comparison with a caller-computed digest.
    #[must_use]
    pub fn verify(&self, sha256: &[u8; SHA256_LEN]) -> bool {
        digests_equal(&self.sha256, sha256)
    }
}

impl fmt::Debug for ChecksumLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChecksumLine")
            .field("line", &self.line)
            .field("name", &self.name)
            .field("sha256", &HexDigest(&self.sha256))
            .finish()
    }
}

/// Iterator over the lines of a `sha256sum` file. Created by
/// [`parse_sha256sum`].
///
/// Yields `Ok` for each valid line and stops after the first `Err` (fused).
/// Work is linear in the input length; no line is scanned past
/// [`MAX_LINE_LEN`] + 1 bytes.
#[derive(Debug, Clone)]
pub struct ChecksumLines<'a> {
    input: &'a [u8],
    pos: usize,
    line: u32,
    done: bool,
}

/// Parses `sha256sum` text strictly. An empty input yields no lines.
#[must_use]
pub fn parse_sha256sum(input: &[u8]) -> ChecksumLines<'_> {
    ChecksumLines {
        input,
        pos: 0,
        line: 0,
        done: false,
    }
}

impl<'a> Iterator for ChecksumLines<'a> {
    type Item = Result<ChecksumLine<'a>, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let input: &'a [u8] = self.input;
        let rest = input.get(self.pos..).unwrap_or(&[]);
        if rest.is_empty() {
            self.done = true;
            return None;
        }
        self.line = self.line.saturating_add(1);
        let line = self.line;
        let limit = rest.len().min(MAX_LINE_LEN.saturating_add(1));
        let window = rest.get(..limit).unwrap_or(&[]);
        let Some(newline) = window.iter().position(|&b| b == b'\n') else {
            self.done = true;
            let kind = if rest.len() > MAX_LINE_LEN {
                ParseErrorKind::LineTooLong
            } else {
                ParseErrorKind::MissingNewline
            };
            return Some(Err(ParseError { line, kind }));
        };
        let text = window.get(..newline).unwrap_or(&[]);
        self.pos = self.pos.saturating_add(newline).saturating_add(1);
        match parse_line(text) {
            Ok((sha256, name)) => Some(Ok(ChecksumLine { line, name, sha256 })),
            Err(kind) => {
                self.done = true;
                Some(Err(ParseError { line, kind }))
            }
        }
    }
}

impl core::iter::FusedIterator for ChecksumLines<'_> {}

fn parse_line(text: &[u8]) -> Result<([u8; SHA256_LEN], &str), ParseErrorKind> {
    match text.first() {
        None => return Err(ParseErrorKind::EmptyLine),
        Some(b'\\') => return Err(ParseErrorKind::UnsupportedEscape),
        Some(_) => {}
    }
    if text.last() == Some(&b'\r') {
        return Err(ParseErrorKind::UnsupportedLineEnding);
    }
    let Some((hex, rest)) = text.split_at_checked(2 * SHA256_LEN) else {
        return Err(ParseErrorKind::InvalidHex);
    };
    let sha256 = parse_sha256_hex(hex).ok_or(ParseErrorKind::InvalidHex)?;
    let Some(name) = rest.strip_prefix(b"  ") else {
        return Err(ParseErrorKind::InvalidSeparator);
    };
    let name = core::str::from_utf8(name).map_err(|_| ParseErrorKind::InvalidName)?;
    if !is_valid_artifact_id(name) {
        return Err(ParseErrorKind::InvalidName);
    }
    Ok((sha256, name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArtifactKind, Entry};
    use std::string::String;
    use std::vec::Vec;

    const HEX_A: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    type Outcome = Result<(u32, String), ParseErrorKind>;

    fn digest_a() -> [u8; 32] {
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = i as u8;
        }
        d
    }

    fn outcomes(input: &[u8]) -> Vec<Outcome> {
        parse_sha256sum(input)
            .map(|r| {
                r.map(|l| (l.line(), String::from(l.name())))
                    .map_err(|e| e.kind)
            })
            .collect()
    }

    fn only_err(kind: ParseErrorKind) -> Vec<Outcome> {
        std::vec![Err(kind)]
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(parse_sha256_hex(HEX_A.as_bytes()), Some(digest_a()));
        let upper = HEX_A.to_ascii_uppercase();
        assert_eq!(parse_sha256_hex(upper.as_bytes()), Some(digest_a()));
        assert_eq!(parse_sha256_hex(&HEX_A.as_bytes()[..63]), None);
        let mut bad = HEX_A.as_bytes().to_vec();
        bad[10] = b'g';
        assert_eq!(parse_sha256_hex(&bad), None);
    }

    #[test]
    fn writer_then_parser_round_trip() {
        let mut m = Manifest::<3>::new("C", "T", 0).unwrap();
        m.push(Entry::new("fw/app.bin", ArtifactKind::FirmwareImage, 1, digest_a()).unwrap())
            .unwrap();
        m.push(Entry::new("dump.bin", ArtifactKind::FlashDump, 2, [0xFF; 32]).unwrap())
            .unwrap();
        let mut text = String::new();
        m.write_sha256sum(&mut text).unwrap();
        assert_eq!(
            text,
            std::format!("{HEX_A}  fw/app.bin\n{}  dump.bin\n", "ff".repeat(32))
        );
        let parsed: Vec<ChecksumLine<'_>> = parse_sha256sum(text.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(parsed.len(), 2);
        for (line, entry) in parsed.iter().zip(m.entries()) {
            assert_eq!(line.name(), entry.id());
            assert_eq!(line.sha256(), entry.sha256());
            assert!(line.verify(entry.sha256()));
            assert!(m
                .verify(line.name(), entry.size(), line.sha256())
                .unwrap()
                .is_match());
        }
        assert_eq!(parsed[1].line(), 2);
    }

    #[test]
    fn empty_input_yields_nothing() {
        assert!(outcomes(b"").is_empty());
    }

    #[test]
    fn rejections() {
        let ok = std::format!("{HEX_A}  a.bin");
        let cases: [(String, ParseErrorKind); 10] = [
            (String::from("\n"), ParseErrorKind::EmptyLine),
            (ok.clone(), ParseErrorKind::MissingNewline),
            (std::format!("{ok}\r\n"), ParseErrorKind::UnsupportedLineEnding),
            (std::format!("\\{ok}\n"), ParseErrorKind::UnsupportedEscape),
            (std::format!("{HEX_A} a.bin\n"), ParseErrorKind::InvalidSeparator),
            (std::format!("{HEX_A} *a.bin\n"), ParseErrorKind::InvalidSeparator),
            (std::format!("{HEX_A}\ta.bin\n"), ParseErrorKind::InvalidSeparator),
            (std::format!("{HEX_A}  ../a.bin\n"), ParseErrorKind::InvalidName),
            (String::from("SHA256 (a.bin) = 00\n"), ParseErrorKind::InvalidHex),
            (std::format!("{}  a.bin\n", &HEX_A[..62]), ParseErrorKind::InvalidHex),
        ];
        for (input, kind) in cases {
            assert_eq!(outcomes(input.as_bytes()), only_err(kind), "{input:?}");
        }
        // Three spaces: the name would start with a space.
        let three = std::format!("{HEX_A}   a.bin\n");
        assert_eq!(outcomes(three.as_bytes()), only_err(ParseErrorKind::InvalidName));
        // Name missing entirely.
        let no_name = std::format!("{HEX_A}  \n");
        assert_eq!(outcomes(no_name.as_bytes()), only_err(ParseErrorKind::InvalidName));
        // Non-UTF-8 name bytes.
        let mut raw = std::format!("{HEX_A}  a").into_bytes();
        raw.push(0xFF);
        raw.push(b'\n');
        assert_eq!(outcomes(&raw), only_err(ParseErrorKind::InvalidName));
    }

    #[test]
    fn stops_after_first_error_with_line_number() {
        let input = std::format!("{HEX_A}  a\n\n{HEX_A}  b\n");
        let all: Vec<Result<ChecksumLine<'_>, ParseError>> =
            parse_sha256sum(input.as_bytes()).collect();
        assert_eq!(all.len(), 2);
        assert!(all[0].is_ok());
        assert_eq!(
            all[1],
            Err(ParseError {
                line: 2,
                kind: ParseErrorKind::EmptyLine
            })
        );
    }

    #[test]
    fn line_length_limit() {
        let max_name = "n".repeat(MAX_ARTIFACT_ID_LEN);
        let line = std::format!("{HEX_A}  {max_name}\n");
        assert_eq!(line.len(), MAX_LINE_LEN + 1);
        let expected: Vec<Outcome> = std::vec![Ok((1, max_name.clone()))];
        assert_eq!(outcomes(line.as_bytes()), expected);

        let too_long = std::format!("{HEX_A}  {max_name}n\n");
        assert_eq!(outcomes(too_long.as_bytes()), only_err(ParseErrorKind::LineTooLong));
        // Same length without a newline: still reported as too long.
        let too_long_no_nl = std::format!("{HEX_A}  {max_name}n");
        assert_eq!(
            outcomes(too_long_no_nl.as_bytes()),
            only_err(ParseErrorKind::LineTooLong)
        );
        // Long garbage without newline is bounded.
        let garbage = "x".repeat(10_000);
        assert_eq!(outcomes(garbage.as_bytes()), only_err(ParseErrorKind::LineTooLong));
    }

    #[test]
    fn uppercase_hex_accepted_and_verify_detects_mismatch() {
        let input = std::format!("{}  a\n", HEX_A.to_ascii_uppercase());
        let line = parse_sha256sum(input.as_bytes()).next().unwrap().unwrap();
        assert_eq!(line.sha256(), &digest_a());
        assert!(!line.verify(&[0; 32]));
    }
}
