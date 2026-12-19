//! Bounded HTTPU message parser for SSDP (UPnP Device Architecture 2.0,
//! clause 1; HTTP message syntax per RFC 9112 §2–§5, paraphrased).

use core::fmt;

use crate::error::Error;

/// Splits at the first `b`, excluding it.
pub(crate) fn split_once_byte(s: &[u8], b: u8) -> Option<(&[u8], &[u8])> {
    let i = s.iter().position(|&c| c == b)?;
    Some((s.get(..i)?, s.get(i + 1..)?))
}

/// Trims optional whitespace (SP / HTAB) on both sides.
pub(crate) fn trim_ows(mut s: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = s {
        s = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = s {
        s = rest;
    }
    s
}

/// ASCII case-insensitive prefix test.
pub(crate) fn starts_with_ci(s: &[u8], prefix: &[u8]) -> bool {
    s.get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

/// HTTP `tchar` (RFC 9110 §5.6.2).
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_'
                | b'`' | b'|' | b'~'
        )
}

fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| is_token_char(b))
}

/// Parsing limits. All limits are inclusive maxima.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParseLimits {
    /// Maximum datagram length. Default 4096.
    pub max_message_len: usize,
    /// Maximum length of one line without CR LF. Default 1024.
    pub max_line_len: usize,
    /// Maximum number of header lines (also capped by the message's `H`).
    /// Default 32.
    pub max_headers: usize,
}

impl ParseLimits {
    /// Default limits.
    pub const fn new() -> Self {
        Self {
            max_message_len: 4096,
            max_line_len: 1024,
            max_headers: 32,
        }
    }

    /// Sets `max_message_len`.
    pub const fn with_max_message_len(self, max_message_len: usize) -> Self {
        Self {
            max_message_len,
            ..self
        }
    }

    /// Sets `max_line_len`.
    pub const fn with_max_line_len(self, max_line_len: usize) -> Self {
        Self {
            max_line_len,
            ..self
        }
    }

    /// Sets `max_headers`.
    pub const fn with_max_headers(self, max_headers: usize) -> Self {
        Self {
            max_headers,
            ..self
        }
    }
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self::new()
    }
}

/// Request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method<'a> {
    /// `NOTIFY` (advertisement).
    Notify,
    /// `M-SEARCH` (search request).
    MSearch,
    /// Any other token (methods are case-sensitive, RFC 9110 §9.1).
    Other(&'a [u8]),
}

impl<'a> Method<'a> {
    fn from_token(t: &'a [u8]) -> Self {
        match t {
            b"NOTIFY" => Self::Notify,
            b"M-SEARCH" => Self::MSearch,
            other => Self::Other(other),
        }
    }
}

/// The first line of the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StartLine<'a> {
    /// `METHOD SP request-target SP HTTP-version`.
    Request {
        /// Method.
        method: Method<'a>,
        /// Request target (`*` for SSDP).
        target: &'a [u8],
        /// Version token, e.g. `HTTP/1.1`.
        version: &'a [u8],
    },
    /// `HTTP-version SP status-code [SP reason-phrase]`.
    Response {
        /// Version token.
        version: &'a [u8],
        /// Three-digit status code.
        status: u16,
        /// Reason phrase (may be empty).
        reason: &'a [u8],
    },
}

/// Coarse message kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MessageKind {
    /// `NOTIFY` advertisement.
    Notify,
    /// `M-SEARCH` request.
    MSearch,
    /// Response (search response when status is 200).
    Response {
        /// Status code.
        status: u16,
    },
    /// Any other request method.
    OtherRequest,
}

/// Header names this crate interprets (case-insensitive).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KnownHeader {
    /// `HOST`.
    Host,
    /// `CACHE-CONTROL`.
    CacheControl,
    /// `LOCATION`.
    Location,
    /// `NT` (notification type).
    Nt,
    /// `NTS` (notification sub type).
    Nts,
    /// `ST` (search target).
    St,
    /// `USN` (unique service name).
    Usn,
    /// `SERVER`.
    Server,
    /// `MAN`.
    Man,
    /// `MX`.
    Mx,
    /// `EXT`.
    Ext,
    /// `DATE`.
    Date,
    /// `USER-AGENT`.
    UserAgent,
    /// `BOOTID.UPNP.ORG`.
    BootId,
    /// `CONFIGID.UPNP.ORG`.
    ConfigId,
    /// `NEXTBOOTID.UPNP.ORG`.
    NextBootId,
    /// `SEARCHPORT.UPNP.ORG`.
    SearchPort,
    /// `SECURELOCATION.UPNP.ORG`.
    SecureLocation,
    /// `CPFN.UPNP.ORG` (UDA 2.0 control point friendly name, sent in
    /// `M-SEARCH`).
    Cpfn,
}

impl KnownHeader {
    /// Every known header, in a fixed order.
    pub const ALL: [KnownHeader; 19] = [
        Self::Host,
        Self::CacheControl,
        Self::Location,
        Self::Nt,
        Self::Nts,
        Self::St,
        Self::Usn,
        Self::Server,
        Self::Man,
        Self::Mx,
        Self::Ext,
        Self::Date,
        Self::UserAgent,
        Self::BootId,
        Self::ConfigId,
        Self::NextBootId,
        Self::SearchPort,
        Self::SecureLocation,
        Self::Cpfn,
    ];

    /// Canonical header name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Host => "HOST",
            Self::CacheControl => "CACHE-CONTROL",
            Self::Location => "LOCATION",
            Self::Nt => "NT",
            Self::Nts => "NTS",
            Self::St => "ST",
            Self::Usn => "USN",
            Self::Server => "SERVER",
            Self::Man => "MAN",
            Self::Mx => "MX",
            Self::Ext => "EXT",
            Self::Date => "DATE",
            Self::UserAgent => "USER-AGENT",
            Self::BootId => "BOOTID.UPNP.ORG",
            Self::ConfigId => "CONFIGID.UPNP.ORG",
            Self::NextBootId => "NEXTBOOTID.UPNP.ORG",
            Self::SearchPort => "SEARCHPORT.UPNP.ORG",
            Self::SecureLocation => "SECURELOCATION.UPNP.ORG",
            Self::Cpfn => "CPFN.UPNP.ORG",
        }
    }

    /// Case-insensitive lookup.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|h| name.eq_ignore_ascii_case(h.name().as_bytes()))
    }
}

/// One header line. `Debug` shows the name and only the value length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Header<'a> {
    /// Field name as received.
    pub name: &'a [u8],
    /// Field value with surrounding SP/HTAB removed.
    pub value: &'a [u8],
}

impl Header<'_> {
    /// The known header this line is, if any.
    pub fn known(&self) -> Option<KnownHeader> {
        KnownHeader::from_name(self.name)
    }

    /// `true` if the name equals `h` ignoring ASCII case.
    pub fn is(&self, h: KnownHeader) -> bool {
        self.name.eq_ignore_ascii_case(h.name().as_bytes())
    }
}

impl fmt::Debug for Header<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Header")
            .field("name", &core::str::from_utf8(self.name).unwrap_or("<non-utf8>"))
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Line splitter: LF-terminated lines with an optional CR before the LF.
struct Lines<'a> {
    rest: &'a [u8],
}

impl<'a> Lines<'a> {
    fn next_line(&mut self) -> Option<&'a [u8]> {
        if self.rest.is_empty() {
            return None;
        }
        let line = match split_once_byte(self.rest, b'\n') {
            Some((line, rest)) => {
                self.rest = rest;
                line
            }
            None => {
                let line = self.rest;
                self.rest = &[];
                line
            }
        };
        Some(line.strip_suffix(&b"\r"[..]).unwrap_or(line))
    }
}

fn parse_status(code: &[u8]) -> Option<u16> {
    match code {
        [a, b, c] if a.is_ascii_digit() && b.is_ascii_digit() && c.is_ascii_digit() => Some(
            u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0'),
        ),
        _ => None,
    }
}

fn parse_start_line(line: &[u8]) -> Result<StartLine<'_>, Error> {
    if starts_with_ci(line, b"HTTP/") {
        let (version, rest) = split_once_byte(line, b' ').ok_or(Error::MalformedStartLine)?;
        let (code, reason) = split_once_byte(rest, b' ').unwrap_or((rest, &[][..]));
        let status = parse_status(code).ok_or(Error::MalformedStartLine)?;
        return Ok(StartLine::Response {
            version,
            status,
            reason,
        });
    }
    let (method, rest) = split_once_byte(line, b' ').ok_or(Error::MalformedStartLine)?;
    let (target, version) = split_once_byte(rest, b' ').ok_or(Error::MalformedStartLine)?;
    if !is_token(method) || target.is_empty() || version.is_empty() || version.contains(&b' ') {
        return Err(Error::MalformedStartLine);
    }
    Ok(StartLine::Request {
        method: Method::from_token(method),
        target,
        version,
    })
}

/// A parsed SSDP message with up to `H` header lines, borrowing the datagram.
///
/// RAM: `H` header slots of two slices each (≈ 16 B per slot on 32-bit
/// targets, 32 B on 64-bit hosts), plus the start line. Estimate only.
#[derive(Clone)]
pub struct SsdpMessage<'a, const H: usize> {
    start: StartLine<'a>,
    headers: [Header<'a>; H],
    count: usize,
    body_len: usize,
    terminated: bool,
}

impl<'a, const H: usize> SsdpMessage<'a, H> {
    /// Parses one datagram.
    ///
    /// Lines end with LF, optionally preceded by CR. Header values are
    /// trimmed of SP/HTAB. Parsing stops at the first empty line; the
    /// remaining octets are counted as body and not interpreted. A datagram
    /// that ends without the empty line is accepted
    /// ([`SsdpMessage::is_terminated`] returns `false`).
    pub fn parse(bytes: &'a [u8], limits: &ParseLimits) -> Result<Self, Error> {
        if bytes.is_empty() {
            return Err(Error::Empty);
        }
        if bytes.len() > limits.max_message_len {
            return Err(Error::MessageTooLong);
        }
        let mut lines = Lines { rest: bytes };
        let first = lines.next_line().ok_or(Error::Empty)?;
        if first.len() > limits.max_line_len {
            return Err(Error::LineTooLong);
        }
        let start = parse_start_line(first)?;
        let cap = H.min(limits.max_headers);
        let empty = Header {
            name: &[],
            value: &[],
        };
        let mut headers = [empty; H];
        let mut count = 0usize;
        let mut terminated = false;
        let mut body_len = 0usize;
        // Bounded: every iteration consumes at least one octet.
        while let Some(line) = lines.next_line() {
            if line.is_empty() {
                terminated = true;
                body_len = lines.rest.len();
                break;
            }
            if line.len() > limits.max_line_len {
                return Err(Error::LineTooLong);
            }
            if matches!(line.first(), Some(b' ' | b'\t')) {
                return Err(Error::ObsoleteLineFolding);
            }
            let (name, value) = split_once_byte(line, b':').ok_or(Error::MalformedHeader)?;
            if !is_token(name) {
                return Err(Error::MalformedHeader);
            }
            if count >= cap {
                return Err(Error::TooManyHeaders);
            }
            let slot = headers.get_mut(count).ok_or(Error::TooManyHeaders)?;
            *slot = Header {
                name,
                value: trim_ows(value),
            };
            count += 1;
        }
        Ok(Self {
            start,
            headers,
            count,
            body_len,
            terminated,
        })
    }

    /// The start line.
    pub fn start_line(&self) -> StartLine<'a> {
        self.start
    }

    /// Coarse message kind.
    pub fn kind(&self) -> MessageKind {
        match self.start {
            StartLine::Request {
                method: Method::Notify,
                ..
            } => MessageKind::Notify,
            StartLine::Request {
                method: Method::MSearch,
                ..
            } => MessageKind::MSearch,
            StartLine::Request { .. } => MessageKind::OtherRequest,
            StartLine::Response { status, .. } => MessageKind::Response { status },
        }
    }

    /// All header lines in order.
    pub fn headers(&self) -> &[Header<'a>] {
        self.headers.get(..self.count).unwrap_or(&[])
    }

    /// Value of the first occurrence of a known header.
    pub fn get(&self, h: KnownHeader) -> Option<&'a [u8]> {
        self.headers().iter().find(|x| x.is(h)).map(|x| x.value)
    }

    /// Value of the first header named `name` (ASCII case-insensitive).
    pub fn get_raw(&self, name: &[u8]) -> Option<&'a [u8]> {
        self.headers()
            .iter()
            .find(|x| x.name.eq_ignore_ascii_case(name))
            .map(|x| x.value)
    }

    /// Number of occurrences of a known header.
    pub fn count(&self, h: KnownHeader) -> usize {
        self.headers().iter().filter(|x| x.is(h)).count()
    }

    /// Octets after the empty line (SSDP messages carry no body).
    pub fn body_len(&self) -> usize {
        self.body_len
    }

    /// `true` if the header section ended with an empty line.
    pub fn is_terminated(&self) -> bool {
        self.terminated
    }
}

impl<const H: usize> fmt::Debug for SsdpMessage<'_, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SsdpMessage")
            .field("kind", &self.kind())
            .field("headers", &self.headers())
            .field("body_len", &self.body_len)
            .field("terminated", &self.terminated)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const NOTIFY: &[u8] = b"NOTIFY * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
CACHE-CONTROL: max-age=1800\r\n\
NTS: ssdp:alive\r\n\
\r\n";

    #[test]
    fn parses_notify() {
        let m: SsdpMessage<'_, 8> = SsdpMessage::parse(NOTIFY, &ParseLimits::new()).unwrap();
        assert_eq!(m.kind(), MessageKind::Notify);
        assert_eq!(m.headers().len(), 3);
        assert_eq!(m.get(KnownHeader::Host), Some(&b"239.255.255.250:1900"[..]));
        assert_eq!(m.get_raw(b"nts"), Some(&b"ssdp:alive"[..]));
        assert!(m.is_terminated());
        assert_eq!(m.body_len(), 0);
    }

    #[test]
    fn accepts_bare_lf_and_missing_final_line() {
        let m: SsdpMessage<'_, 4> =
            SsdpMessage::parse(b"M-SEARCH * HTTP/1.1\nST: ssdp:all", &ParseLimits::new()).unwrap();
        assert_eq!(m.kind(), MessageKind::MSearch);
        assert_eq!(m.get(KnownHeader::St), Some(&b"ssdp:all"[..]));
        assert!(!m.is_terminated());
    }

    #[test]
    fn parses_response_status_line() {
        let m: SsdpMessage<'_, 4> =
            SsdpMessage::parse(b"HTTP/1.1 200 OK\r\nEXT:\r\n\r\n", &ParseLimits::new()).unwrap();
        assert_eq!(m.kind(), MessageKind::Response { status: 200 });
        assert_eq!(m.get(KnownHeader::Ext), Some(&b""[..]));
        let m: SsdpMessage<'_, 4> =
            SsdpMessage::parse(b"HTTP/1.1 404\r\n\r\n", &ParseLimits::new()).unwrap();
        assert!(matches!(m.start_line(), StartLine::Response { status: 404, reason: b"", .. }));
    }

    #[test]
    fn start_line_errors() {
        let l = ParseLimits::new();
        let bad_lines: [&[u8]; 5] = [
            b"NOTIFY\r\n",
            b"NOTIFY *\r\n",
            b"HTTP/1.1 2000 OK\r\n",
            b"\r\n",
            b"N(T * HTTP/1.1",
        ];
        for bad in bad_lines {
            assert_eq!(
                SsdpMessage::<'_, 4>::parse(bad, &l).unwrap_err(),
                Error::MalformedStartLine,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn header_errors() {
        let l = ParseLimits::new();
        assert_eq!(
            SsdpMessage::<'_, 4>::parse(b"NOTIFY * HTTP/1.1\r\nNOCOLON\r\n", &l).unwrap_err(),
            Error::MalformedHeader
        );
        assert_eq!(
            SsdpMessage::<'_, 4>::parse(b"NOTIFY * HTTP/1.1\r\nBAD NAME: x\r\n", &l).unwrap_err(),
            Error::MalformedHeader
        );
        assert_eq!(
            SsdpMessage::<'_, 4>::parse(b"NOTIFY * HTTP/1.1\r\nA: b\r\n c\r\n", &l).unwrap_err(),
            Error::ObsoleteLineFolding
        );
        assert_eq!(SsdpMessage::<'_, 4>::parse(b"", &l).unwrap_err(), Error::Empty);
    }

    #[test]
    fn line_length_boundary() {
        // Start line "NOTIFY * HTTP/1.1" is 17 octets.
        let at = ParseLimits::new().with_max_line_len(17);
        assert!(SsdpMessage::<'_, 1>::parse(b"NOTIFY * HTTP/1.1\r\n\r\n", &at).is_ok());
        let below = ParseLimits::new().with_max_line_len(16);
        assert_eq!(
            SsdpMessage::<'_, 1>::parse(b"NOTIFY * HTTP/1.1\r\n\r\n", &below).unwrap_err(),
            Error::LineTooLong
        );
    }

    #[test]
    fn header_capacity_boundary() {
        let msg = b"NOTIFY * HTTP/1.1\r\nA: 1\r\nB: 2\r\n\r\n";
        assert!(SsdpMessage::<'_, 2>::parse(msg, &ParseLimits::new()).is_ok());
        assert_eq!(
            SsdpMessage::<'_, 1>::parse(msg, &ParseLimits::new()).unwrap_err(),
            Error::TooManyHeaders
        );
        let limited = ParseLimits::new().with_max_headers(1);
        assert_eq!(
            SsdpMessage::<'_, 8>::parse(msg, &limited).unwrap_err(),
            Error::TooManyHeaders
        );
    }

    #[test]
    fn message_length_boundary() {
        let msg = b"NOTIFY * HTTP/1.1\r\n\r\n"; // 21 octets
        assert!(SsdpMessage::<'_, 1>::parse(msg, &ParseLimits::new().with_max_message_len(21)).is_ok());
        assert_eq!(
            SsdpMessage::<'_, 1>::parse(msg, &ParseLimits::new().with_max_message_len(20)).unwrap_err(),
            Error::MessageTooLong
        );
    }

    #[test]
    fn body_is_counted_not_parsed() {
        let m: SsdpMessage<'_, 2> =
            SsdpMessage::parse(b"NOTIFY * HTTP/1.1\r\n\r\nNOT: A HEADER", &ParseLimits::new()).unwrap();
        assert_eq!(m.headers().len(), 0);
        assert_eq!(m.body_len(), 13); // "NOT: A HEADER"
    }

    #[test]
    fn duplicate_count_and_case_insensitive_names() {
        let m: SsdpMessage<'_, 4> = SsdpMessage::parse(
            b"NOTIFY * HTTP/1.1\r\nusn: a\r\nUSN: b\r\n\r\n",
            &ParseLimits::new(),
        )
        .unwrap();
        assert_eq!(m.count(KnownHeader::Usn), 2);
        assert_eq!(m.get(KnownHeader::Usn), Some(&b"a"[..]), "first occurrence wins");
    }

    #[test]
    fn trim_and_lookup_helpers() {
        assert_eq!(trim_ows(b" \t x y \t"), b"x y");
        assert_eq!(trim_ows(b"   "), b"");
        assert!(starts_with_ci(b"Http/1.1", b"HTTP/"));
        assert!(!starts_with_ci(b"HTT", b"HTTP/"));
        for h in KnownHeader::ALL {
            assert_eq!(KnownHeader::from_name(h.name().as_bytes()), Some(h));
        }
        assert_eq!(KnownHeader::from_name(b"x-custom"), None);
    }

    #[test]
    fn debug_hides_values() {
        let m: SsdpMessage<'_, 4> = SsdpMessage::parse(
            b"NOTIFY * HTTP/1.1\r\nUSN: uuid:secret-id\r\n\r\n",
            &ParseLimits::new(),
        )
        .unwrap();
        let s = format!("{m:?}");
        assert!(!s.contains("secret"));
        assert!(s.contains("USN"));
    }
}
