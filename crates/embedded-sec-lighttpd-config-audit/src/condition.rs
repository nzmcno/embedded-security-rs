//! Conditions such as `$HTTP["url"] =~ "^/admin"`, as far as they can be followed
//! without a request.

use core::net::IpAddr;

use crate::finding::Place;
use crate::text::{self, Operator, Str};

/// What a condition looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    /// The part outside all conditions.
    Everything,
    Socket,
    Url,
    Host,
    RemoteIp,
    Scheme,
    Query,
    Method,
    /// Any request header.
    Header,
    Unknown,
}

impl Field {
    /// `object` is `HTTP`, `SERVER` or `REQUEST_HEADER`.
    pub(crate) fn new(object: &[u8], name: Str<'_>) -> Self {
        const HTTP: [(&str, Field); 13] = [
            ("url", Field::Url),
            ("host", Field::Host),
            ("referer", Field::Header),
            ("useragent", Field::Header),
            ("user-agent", Field::Header),
            ("language", Field::Header),
            ("cookie", Field::Header),
            ("remoteip", Field::RemoteIp),
            ("remote-ip", Field::RemoteIp),
            ("querystring", Field::Query),
            ("query-string", Field::Query),
            ("request-method", Field::Method),
            ("scheme", Field::Scheme),
        ];
        match object {
            b"HTTP" => HTTP
                .iter()
                .find(|(known, _)| name.is(known))
                .map_or(Self::Unknown, |(_, field)| *field),
            b"SERVER" if name.is("socket") => Self::Socket,
            b"REQUEST_HEADER" => Self::Header,
            _ => Self::Unknown,
        }
    }
}

/// A condition inside another one, or the part outside all conditions.
#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    /// Index of the context around it. Always smaller than its own.
    pub(crate) parent: u8,
    pub(crate) field: Field,
    /// The name in the brackets.
    pub(crate) name: Str<'a>,
    pub(crate) operator: Operator,
    /// `None` if it uses a variable.
    pub(crate) value: Option<Str<'a>>,
    /// Follows an `else`, so that the conditions before it have to fail, too. It
    /// holds for fewer requests than it says.
    pub(crate) is_chained: bool,
    pub(crate) place: Place,
}

impl<'a> Context<'a> {
    pub(crate) const GLOBAL: Context<'static> = Context {
        parent: 0,
        field: Field::Everything,
        name: Str::new(b""),
        operator: Operator::Equal,
        value: None,
        is_chained: false,
        place: Place { file: 0, line: 1 },
    };

    /// Whether lighttpd takes both for the same condition. An `else` before one of
    /// them makes no difference.
    pub(crate) fn is_same(&self, other: &Context<'_>) -> bool {
        let has_same_value = match (self.value, other.value) {
            (Some(value), Some(other)) => value.same_ignoring_case(other),
            _ => false,
        };
        has_same_value
            && self.parent == other.parent
            && self.field == other.field
            && self.operator == other.operator
            && !matches!(
                self.operator,
                Operator::NotStartsWith | Operator::NotEndsWith
            )
            && self.name.same_ignoring_case(other.name)
    }

    /// The condition of an `else` after this one.
    pub(crate) const fn opposite(&self) -> Self {
        let operator = match self.operator {
            Operator::Equal => Operator::NotEqual,
            Operator::NotEqual => Operator::Equal,
            Operator::Matches => Operator::NotMatches,
            Operator::NotMatches => Operator::Matches,
            Operator::StartsWith => Operator::NotStartsWith,
            Operator::NotStartsWith => Operator::StartsWith,
            Operator::EndsWith => Operator::NotEndsWith,
            Operator::NotEndsWith => Operator::EndsWith,
        };
        Self { operator, ..*self }
    }

    /// Whether this block opens a socket.
    pub(crate) fn is_socket(&self) -> bool {
        self.field == Field::Socket && self.operator == Operator::Equal
    }

    /// Whether the condition looks at the address of a file. Two requests for the same
    /// file can differ in everything else, such as the method or the scheme.
    pub(crate) const fn is_about_address(&self) -> bool {
        matches!(self.field, Field::Url | Field::Host | Field::Socket)
    }

    /// Whether the two conditions are for different paths or host names for certain:
    /// one is the opposite of the other, or both name a host.
    pub(crate) fn is_apart_from(&self, other: &Context<'_>) -> bool {
        let (Some(value), Some(other_value)) = (self.value, other.value) else {
            return false;
        };
        if self.field != other.field || !matches!(self.field, Field::Url | Field::Host) {
            return false;
        }
        if self.opposite().operator == other.operator {
            return value.raw() == other_value.raw();
        }
        self.field == Field::Host
            && self.operator == Operator::Equal
            && other.operator == Operator::Equal
            && !host_name(value.raw()).eq_ignore_ascii_case(host_name(other_value.raw()))
    }

    /// Whether the condition leaves out no path and no host: it is always met, or met by
    /// everything on one socket or with one scheme.
    pub(crate) fn is_for_everything(&self) -> bool {
        let is_every_path = self.field == Field::Url
            && self.operator == Operator::Matches
            && !self.is_chained
            && self
                .value
                .is_some_and(|value| ALL_PATHS.contains(&value.raw()));
        let is_every_scheme = !self.is_chained && (self.is_https_only() || self.is_every_http());
        self.is_socket() || is_every_path || is_every_scheme || self.covers(b"/", false)
    }

    /// Whether the client decides by itself if the condition is met.
    pub(crate) const fn is_client_chosen(&self) -> bool {
        matches!(
            self.field,
            Field::Host | Field::Header | Field::Query | Field::Method
        )
    }

    /// Holds for requests over TLS only.
    pub(crate) fn is_https_only(&self) -> bool {
        self.is_scheme("https", "http")
    }

    /// Holds for all requests without TLS, unless an outer condition excludes some.
    pub(crate) fn is_every_http(&self) -> bool {
        self.is_scheme("http", "https") && !self.is_chained
    }

    fn is_scheme(&self, scheme: &str, opposite: &str) -> bool {
        self.field == Field::Scheme
            && self.value.is_some_and(|value| match self.operator {
                Operator::Equal => value.is(scheme),
                Operator::NotEqual => value.is(opposite),
                _ => false,
            })
    }

    /// Holds for a limited set of client addresses only.
    pub(crate) fn limits_address(&self) -> bool {
        self.operator == Operator::Equal && self.has_narrow_network()
    }

    /// Holds for all clients except a limited set.
    pub(crate) fn is_everybody_else(&self) -> bool {
        self.operator == Operator::NotEqual && !self.is_chained && self.has_narrow_network()
    }

    fn has_narrow_network(&self) -> bool {
        self.field == Field::RemoteIp
            && self
                .value
                .is_some_and(|value| is_narrow_network(value.raw()) == Some(true))
    }

    /// Whether the regular expression fits everything.
    pub(crate) fn is_always_met(&self) -> bool {
        let is_open = matches!(
            (self.operator, self.value.map(Str::raw)),
            (
                Operator::Matches,
                Some(b"" | b".*" | b"^.*" | b".*$" | b"^.*$" | b"(.*)" | b"^(.*)$" | b"^(.*)"),
            ) | (Operator::StartsWith | Operator::EndsWith, Some(b""))
        );
        is_open && !self.is_chained && self.field != Field::Socket
    }

    /// Every URL that meets the condition begins like this. Empty if nothing is
    /// known.
    pub(crate) fn url_start(&self) -> &'a [u8] {
        let raw = match self.value {
            Some(value) if self.field == Field::Url => value.raw(),
            _ => return &[],
        };
        match self.operator {
            Operator::Equal | Operator::StartsWith if !raw.contains(&b'\\') => raw,
            Operator::Matches => pattern_start(raw),
            _ => &[],
        }
    }

    /// Whether every URL that begins with `start`, or is exactly `start`, meets the
    /// condition for certain.
    pub(crate) fn covers(&self, start: &[u8], is_exact: bool) -> bool {
        if self.is_always_met() {
            return true;
        }
        let raw = match self.value {
            Some(value) if self.field == Field::Url && !self.is_chained => value.raw(),
            _ => return false,
        };
        if raw.contains(&b'\\') {
            return false;
        }
        match self.operator {
            Operator::Equal => is_exact && start == raw,
            Operator::StartsWith => start.starts_with(raw),
            // The usual way to name a directory: `^/admin($|/)`.
            Operator::Matches => [&b"($|/)"[..], b"(/|$)", b"(?:$|/)", b"(?:/|$)"]
                .into_iter()
                .find_map(|end| raw.strip_prefix(b"^")?.strip_suffix(end))
                .filter(|directory| !directory.iter().any(|byte| is_special(*byte)))
                .and_then(|directory| start.strip_prefix(directory))
                .is_some_and(|rest| rest.starts_with(b"/") || (is_exact && rest.is_empty())),
            _ => false,
        }
    }
}

/// Regular expressions that every path fits.
pub(crate) const ALL_PATHS: [&[u8]; 18] = [
    b"",
    b"^",
    b"/",
    b"^/",
    b".*",
    b"^.*",
    b"^.*$",
    b"(.*)",
    b"^(.*)",
    b"^(.*)$",
    b"/.*",
    b"^/.*",
    b"^/.*$",
    b"/(.*)",
    b"^/(.*)",
    b"^/(.*)$",
    b"^(/.*)",
    b"^(/.*)$",
];

/// A host without its port, which lighttpd does not insist on.
fn host_name(raw: &[u8]) -> &[u8] {
    match raw.iter().rposition(|byte| *byte == b':') {
        // The colons in `[::1]` belong to the address.
        Some(colon) if !raw.ends_with(b"]") => raw.get(..colon).unwrap_or_default(),
        _ => raw,
    }
}

/// Whether a byte has a meaning in a regular expression.
const fn is_special(byte: u8) -> bool {
    matches!(
        byte,
        b'\\' | b'^' | b'$' | b'.' | b'|' | b'?' | b'*' | b'+' | b'(' | b')' | b'[' | b']' | b'{'
            | b'}'
    )
}

/// lighttpd turns simple expressions into plain comparisons.
pub(crate) fn simplify(operator: Operator, value: Str<'_>) -> (Operator, Str<'_>) {
    let raw = value.raw();
    if operator != Operator::Matches {
        return (operator, value);
    }
    let (simple, text, checked) = if let Some(body) = raw.strip_suffix(b"$") {
        if let Some(rest) = body.strip_prefix(b"\\.") {
            // The dot stays.
            (Operator::EndsWith, body.get(1..).unwrap_or_default(), rest)
        } else if let Some(rest) = body.strip_prefix(b"^") {
            (Operator::Equal, rest, rest)
        } else {
            (Operator::EndsWith, body, body)
        }
    } else if let Some(rest) = raw.strip_prefix(b"^") {
        (Operator::StartsWith, rest, rest)
    } else {
        return (operator, value);
    };
    if checked.iter().any(|byte| is_special(*byte)) {
        (operator, value)
    } else {
        (simple, Str::new(text))
    }
}

/// Plain characters at the start of a regular expression that begins with `^`.
fn pattern_start(raw: &[u8]) -> &[u8] {
    let Some(body) = raw.strip_prefix(b"^") else {
        return &[];
    };
    if has_outer_alternative(body) {
        return &[];
    }
    let len = body
        .iter()
        .position(|byte| is_special(*byte))
        .unwrap_or(body.len());
    // These refer to the character before them, which can be missing then.
    let is_optional = matches!(body.get(len), Some(b'?' | b'*' | b'{'));
    let len = len.saturating_sub(usize::from(is_optional));
    body.get(..len).unwrap_or_default()
}

/// Whether there is a `|` outside of all parentheses. `true` if in doubt.
fn has_outer_alternative(body: &[u8]) -> bool {
    // Parentheses in `\Q…\E` and in the comment `(?#…)` are plain characters, and
    // `(?x)` allows comments of another form. Not followed.
    let has_special_group = body
        .windows(3)
        .any(|window| window.starts_with(b"(?") && !window.ends_with(b":"));
    let mut depth = 0_usize;
    let mut bytes = body.iter();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                if bytes.next() == Some(&b'Q') {
                    return true;
                }
            }
            b'(' if has_special_group => return true,
            b'(' => depth = depth.saturating_add(1),
            b')' => depth = depth.saturating_sub(1),
            b'|' if depth == 0 => return true,
            // Parentheses in brackets are plain characters. Not followed.
            b'[' if body.contains(&b'|') => return true,
            _ => {}
        }
    }
    false
}

/// Whether a network such as `192.168.0.0/16` leaves out most addresses. `None` if
/// it is not a network.
pub(crate) fn is_narrow_network(raw: &[u8]) -> Option<bool> {
    let mut parts = raw.split(|byte| *byte == b'/');
    let address = parts.next().unwrap_or_default();
    let bits = parts.next().map(text::number);
    // `[::1]/128` and `::1/128`; lighttpd writes the brackets around both parts, too.
    let address = match (address.strip_prefix(b"["), address.strip_suffix(b"]")) {
        (Some(inner), None) => inner,
        _ => address,
    };
    let bits = match (bits, raw.strip_suffix(b"]")) {
        (None, _) => u64::MAX,
        (Some(Some(bits)), _) => bits,
        // `[2001:db8::/32]`
        (Some(None), Some(inner)) => {
            text::number(inner.rsplit(|byte| *byte == b'/').next().unwrap_or_default())?
        }
        (Some(None), None) => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some(match text::address(address)? {
        IpAddr::V4(_) => bits >= 8,
        IpAddr::V6(address) => {
            let [first, second, ..] = address.octets();
            // fc00::/7 and fe80::/10, addresses that are not routed.
            let is_private = first & 0xFE == 0xFC || (first == 0xFE && second & 0xC0 == 0x80);
            bits >= if is_private { 7 } else { 32 }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context(field: Field, operator: Operator, value: &'static str) -> Context<'static> {
        let (operator, value) = simplify(operator, Str::new(value.as_bytes()));
        Context {
            field,
            operator,
            value: Some(value),
            ..Context::GLOBAL
        }
    }

    #[test]
    fn simple_expressions() {
        for (pattern, operator, value) in [
            ("^/a/", Operator::StartsWith, "/a/"),
            ("^/a$", Operator::Equal, "/a"),
            ("/a$", Operator::EndsWith, "/a"),
            ("\\.php$", Operator::EndsWith, ".php"),
            ("^/a.b", Operator::Matches, "^/a.b"),
            ("/a", Operator::Matches, "/a"),
            ("^/a($|/)", Operator::Matches, "^/a($|/)"),
        ] {
            let context = context(Field::Url, Operator::Matches, pattern);
            assert!(context.operator == operator, "{pattern}");
            assert!(context.value.is_some_and(|text| text.is(value)), "{pattern}");
        }
    }

    #[test]
    fn starts_of_urls() {
        for (pattern, start) in [
            ("^/dav($|/)", "/dav"),
            ("^/a.b", "/a"),
            ("^/ab?", "/a"),
            ("^/ab*", "/a"),
            ("^/a|/b", ""),
            ("^/(a|b)", "/"),
            ("^/a[|]", ""),
            ("^/a\\|b", "/a"),
            // The second `|` is outside of all groups.
            ("^/a\\Q(\\E|/b", ""),
            ("^/a(?#()|/b", ""),
            ("^/a(?:/|$)", "/a"),
            ("/a", ""),
            ("(?i)^/a", ""),
        ] {
            let context = context(Field::Url, Operator::Matches, pattern);
            assert_eq!(context.url_start(), start.as_bytes(), "{pattern}");
        }
        assert_eq!(context(Field::Url, Operator::NotEqual, "/a").url_start(), b"");
        assert_eq!(context(Field::Host, Operator::Equal, "/a").url_start(), b"");
    }

    #[test]
    fn covered_urls() {
        for (pattern, start, is_exact, covers) in [
            ("^/a", "/ab", false, true),
            ("^/a", "/a", true, true),
            ("^/ab", "/a", false, false),
            ("^/a$", "/a", true, true),
            ("^/a$", "/a", false, false),
            ("^/a($|/)", "/a", true, true),
            ("^/a($|/)", "/a", false, false),
            ("^/a(?:/|$)", "/a/b", false, true),
            ("^/a($|/)", "/ab", true, false),
            ("^/a.c($|/)", "/a.c", true, false),
            (".*", "/a", false, true),
        ] {
            let context = context(Field::Url, Operator::Matches, pattern);
            assert_eq!(context.covers(start.as_bytes(), is_exact), covers, "{pattern} {start}");
        }
    }

    #[test]
    fn conditions_that_exclude_each_other() {
        let host = |value| context(Field::Host, Operator::Equal, value);
        for (first, second, is_apart) in [
            ("a", "b", true),
            ("a", "A", false),
            // The port is not compared.
            ("a", "a:8080", false),
            ("a:80", "a:8080", false),
            ("a:80", "b:80", true),
            ("[::1]:80", "[::1]", false),
            ("[::1]", "[::2]", true),
        ] {
            assert_eq!(host(first).is_apart_from(&host(second)), is_apart, "{first} {second}");
        }
        assert!(host("a").is_apart_from(&host("a").opposite()));
        assert!(!host("a").is_apart_from(&host("b").opposite()));

        // `^/a/` is a plain start, `^/a($|/)` is not.
        for pattern in ["^/a/", "\\.pl$", "^/a($|/)"] {
            let url = context(Field::Url, Operator::Matches, pattern);
            assert!(url.is_apart_from(&url.opposite()), "{pattern}");
            assert!(url.opposite().is_apart_from(&url), "{pattern}");
            assert!(!url.opposite().is_apart_from(&url.opposite()), "{pattern}");
        }
        let start = context(Field::Url, Operator::StartsWith, "/a");
        let end = context(Field::Url, Operator::EndsWith, "/a");
        assert!(!start.is_apart_from(&end.opposite()));
        // The same file can be asked for with another method.
        let put = context(Field::Method, Operator::Equal, "PUT");
        assert!(!put.is_apart_from(&put.opposite()));
    }

    #[test]
    fn conditions_for_everything() {
        for (field, operator, value, is_for_everything) in [
            (Field::Url, Operator::Matches, "^/", true),
            (Field::Url, Operator::Matches, "/", true),
            (Field::Url, Operator::Matches, "^/(.*)$", true),
            (Field::Url, Operator::Matches, "^/a", false),
            (Field::Url, Operator::Equal, "/", false),
            (Field::Host, Operator::Matches, ".*", true),
            (Field::Host, Operator::Matches, "/", false),
            (Field::Host, Operator::Equal, "a", false),
            (Field::Scheme, Operator::Equal, "https", true),
            (Field::Scheme, Operator::NotEqual, "https", true),
            (Field::Socket, Operator::Equal, ":80", true),
            (Field::Socket, Operator::NotEqual, ":80", false),
        ] {
            let context = context(field, operator, value);
            assert_eq!(context.is_for_everything(), is_for_everything, "{value}");
        }
        let chained = Context {
            is_chained: true,
            ..context(Field::Url, Operator::Matches, "^/")
        };
        assert!(!chained.is_for_everything());
    }

    #[test]
    fn networks() {
        for (network, is_narrow) in [
            ("127.0.0.1", Some(true)),
            ("10.0.0.0/8", Some(true)),
            ("0.0.0.0/0", Some(false)),
            ("128.0.0.0/1", Some(false)),
            ("::1", Some(true)),
            ("[::1]", Some(true)),
            ("[fe80::]/10", Some(true)),
            ("[fe80::/10]", Some(true)),
            ("fd00::/8", Some(true)),
            ("2000::/3", Some(false)),
            ("::/0", Some(false)),
            ("10.0.0.0/8/8", None),
            ("10.0.0.0/x", None),
            ("example.org", None),
            ("", None),
        ] {
            assert_eq!(is_narrow_network(network.as_bytes()), is_narrow, "{network}");
        }
    }

    #[test]
    fn schemes_and_clients() {
        assert!(context(Field::Scheme, Operator::Equal, "http").is_every_http());
        assert!(context(Field::Scheme, Operator::Equal, "https").opposite().is_every_http());
        assert!(context(Field::Scheme, Operator::NotEqual, "http").is_https_only());
        assert!(!context(Field::Host, Operator::Equal, "http").is_every_http());
        let lan = context(Field::RemoteIp, Operator::Equal, "192.168.0.0/16");
        assert!(lan.limits_address() && !lan.is_everybody_else());
        assert!(lan.opposite().is_everybody_else());
        let chained = Context {
            is_chained: true,
            ..lan
        };
        assert!(chained.limits_address() && !chained.opposite().is_everybody_else());
        assert!(lan.is_same(&lan) && !lan.is_same(&lan.opposite()));
        assert!(lan.is_same(&chained) && chained.is_same(&lan));
        assert!(context(Field::Url, Operator::Equal, "/A").is_same(&context(
            Field::Url,
            Operator::Equal,
            "/a"
        )));
        assert!(Field::new(b"HTTP", Str::new(b"remote-ip")) == Field::RemoteIp);
        assert!(Field::new(b"HTTP", Str::new(b"Url")) == Field::Unknown);
        assert!(Field::new(b"SERVER", Str::new(b"port")) == Field::Unknown);
    }
}
