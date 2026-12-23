//! The identification string (RFC 4253 section 4.2).

use crate::{Error, Printable, Role};

/// Longest identification string, line end included (RFC 4253 section 4.2).
pub const MAX_IDENTIFICATION_LEN: usize = 255;

/// Most bytes accepted before a server's identification string. The RFC sets
/// no limit; this one is the crate's own.
pub const MAX_PREAMBLE_LEN: usize = 8192;

const PREFIX: &[u8] = b"SSH-";

/// What the `protoversion` field announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// `2.0`.
    V2,
    /// `1.99`: SSH-2, and SSH-1 for old clients (RFC 4253 section 5.1).
    V2WithV1,
    /// Any other `1.x`: SSH-1 only.
    V1,
    /// Anything else. See [`Identification::protocol_text`].
    Unknown,
}

impl ProtocolVersion {
    fn from_text(text: &[u8]) -> Self {
        match text {
            b"2.0" => Self::V2,
            b"1.99" => Self::V2WithV1,
            _ => match text.strip_prefix(b"1.") {
                Some(minor) if !minor.is_empty() && minor.iter().all(u8::is_ascii_digit) => {
                    Self::V1
                }
                _ => Self::Unknown,
            },
        }
    }
}

/// A parsed identification string:
/// `SSH-protoversion-softwareversion [SP comments]`.
///
/// The software and comment texts are whatever the peer chose to send. They
/// identify nothing reliably, and they are escaped when printed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identification<'a> {
    preamble: Printable<'a>,
    line: Printable<'a>,
    protocol: Printable<'a>,
    software: Printable<'a>,
    comments: Option<Printable<'a>>,
    has_cr: bool,
}

impl<'a> Identification<'a> {
    /// Parses the start of the byte stream that `sender` sent. Returns the
    /// identification string and the bytes after it.
    ///
    /// A server may send other lines first; they are skipped and available as
    /// [`preamble`](Self::preamble).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if the line is not complete yet. Otherwise the
    /// stream is not SSH or breaks a limit; see [`Error`].
    pub fn parse(input: &'a [u8], sender: Role) -> Result<(Self, &'a [u8]), Error> {
        let mut rest = input;
        let mut preamble_len = 0;
        // `zip` stops at the shorter side, so an incomplete prefix also matches
        // and is then reported as truncated.
        while !rest.iter().zip(PREFIX).all(|(byte, expected)| byte == expected) {
            if sender == Role::Client {
                return Err(Error::NotIdentification);
            }
            let (line, after) = split_line(rest, MAX_PREAMBLE_LEN - preamble_len)
                .map_err(|e| e.unwrap_or(Error::PreambleTooLong))?;
            preamble_len += line.len() + 1;
            rest = after;
        }
        let (line, after) = split_line(rest, MAX_IDENTIFICATION_LEN)
            .map_err(|e| e.unwrap_or(Error::IdentificationTooLong))?;
        let preamble = input.get(..preamble_len).unwrap_or_default();
        Ok((Self::from_line(preamble, line)?, after))
    }

    /// `line` excludes the line feed.
    fn from_line(preamble: &'a [u8], line: &'a [u8]) -> Result<Self, Error> {
        let (line, has_cr) = match line.strip_suffix(b"\r") {
            Some(text) => (text, true),
            None => (line, false),
        };
        if line.contains(&0) {
            return Err(Error::MalformedIdentification);
        }
        let (protocol, tail) = line
            .strip_prefix(PREFIX)
            .and_then(|fields| split_once(fields, b'-'))
            .ok_or(Error::MalformedIdentification)?;
        let (software, comments) = match split_once(tail, b' ') {
            Some((software, comments)) => (software, Some(Printable::new(comments))),
            None => (tail, None),
        };
        Ok(Self {
            preamble: Printable::new(preamble),
            line: Printable::new(line),
            protocol: Printable::new(protocol),
            software: Printable::new(software),
            comments,
            has_cr,
        })
    }

    /// The announced protocol version.
    #[must_use]
    pub fn protocol_version(&self) -> ProtocolVersion {
        ProtocolVersion::from_text(self.protocol.as_bytes())
    }

    /// The `protoversion` field.
    #[must_use]
    pub const fn protocol_text(&self) -> Printable<'a> {
        self.protocol
    }

    /// The `softwareversion` field, up to the first space.
    #[must_use]
    pub const fn software(&self) -> Printable<'a> {
        self.software
    }

    /// The text after the first space, if there is a space.
    #[must_use]
    pub const fn comments(&self) -> Option<Printable<'a>> {
        self.comments
    }

    /// Everything a server sent before its identification string, line ends
    /// included.
    #[must_use]
    pub const fn preamble(&self) -> Printable<'a> {
        self.preamble
    }

    /// The identification string without its line end, as it enters the
    /// exchange hash (RFC 4253 section 8).
    #[must_use]
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.line.as_bytes()
    }

    /// Whether the line follows RFC 4253 section 4.2: both version fields are
    /// not empty and consist of printable US-ASCII without spaces and minus
    /// signs, and the line ended with CR LF. The CR may be missing for `1.x`
    /// (section 5.1).
    #[must_use]
    pub fn is_conforming(&self) -> bool {
        let is_field = |field: Printable<'_>| {
            !field.is_empty()
                && field
                    .as_bytes()
                    .iter()
                    .all(|&byte| byte.is_ascii_graphic() && byte != b'-')
        };
        let cr_optional = matches!(
            self.protocol_version(),
            ProtocolVersion::V1 | ProtocolVersion::V2WithV1
        );
        is_field(self.protocol) && is_field(self.software) && (self.has_cr || cr_optional)
    }
}

/// Splits after the first line feed within `limit` bytes; the line excludes it.
/// `Err(None)` means that the limit is exhausted.
fn split_line(input: &[u8], limit: usize) -> Result<(&[u8], &[u8]), Option<Error>> {
    let window = input.get(..limit).unwrap_or(input);
    split_once(window, b'\n')
        .and_then(|(line, _)| Some((line, input.get(line.len() + 1..)?)))
        .ok_or(if window.len() == limit {
            None
        } else {
            Some(Error::Truncated)
        })
}

/// Splits around the first `separator`.
fn split_once(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|&byte| byte == separator)?;
    let (head, tail) = bytes.split_at_checked(at)?;
    Some((head, tail.get(1..)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn version(text: &[u8]) -> ProtocolVersion {
        ProtocolVersion::from_text(text)
    }

    #[test]
    fn protocol_versions() {
        assert_eq!(version(b"2.0"), ProtocolVersion::V2);
        assert_eq!(version(b"1.99"), ProtocolVersion::V2WithV1);
        assert_eq!(version(b"1.5"), ProtocolVersion::V1);
        assert_eq!(version(b"1.3"), ProtocolVersion::V1);
        for other in [&b""[..], b"1.", b"1", b"1.x", b"2.1", b"2.0 ", b"3.0"] {
            assert_eq!(version(other), ProtocolVersion::Unknown);
        }
    }

    #[test]
    fn split_line_limits() {
        assert_eq!(split_line(b"ab\ncd", 3), Ok((&b"ab"[..], &b"cd"[..])));
        assert_eq!(split_line(b"ab\ncd", 2), Err(None));
        assert_eq!(split_line(b"ab", 3), Err(Some(Error::Truncated)));
        assert_eq!(split_line(b"\n", 1), Ok((&b""[..], &b""[..])));
        assert_eq!(split_line(b"", 0), Err(None));
    }
}
