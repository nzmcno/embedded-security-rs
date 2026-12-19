//! Allocation-free helpers for SSDP header values.

use crate::error::FieldError;
use crate::message::{starts_with_ci, trim_ows};

/// Maximum number of comma-separated `CACHE-CONTROL` directives examined.
pub const MAX_CACHE_DIRECTIVES: usize = 16;
/// Maximum number of whitespace-separated `SERVER` tokens examined.
pub const MAX_SERVER_TOKENS: usize = 32;

/// Parses 1..=10 ASCII digits into a `u32` (no sign, no whitespace).
pub fn parse_decimal_u32(v: &[u8]) -> Result<u32, FieldError> {
    if v.is_empty() || v.len() > 10 {
        return Err(FieldError::BadNumber);
    }
    let mut n: u32 = 0;
    for &b in v {
        if !b.is_ascii_digit() {
            return Err(FieldError::BadNumber);
        }
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(u32::from(b - b'0')))
            .ok_or(FieldError::BadNumber)?;
    }
    Ok(n)
}

/// Extracts `max-age` (seconds) from a `CACHE-CONTROL` value
/// (RFC 9111 §5.2; UDA 2.0 clause 1 requires it on advertisements and
/// search responses). Accepts optional whitespace around `=` and a quoted
/// number.
pub fn parse_max_age(value: &[u8]) -> Result<u32, FieldError> {
    for directive in value.split(|&b| b == b',').take(MAX_CACHE_DIRECTIVES) {
        let d = trim_ows(directive);
        if !starts_with_ci(d, b"max-age") {
            continue;
        }
        let rest = trim_ows(d.get(7..).unwrap_or(&[]));
        let Some(rest) = rest.strip_prefix(&b"="[..]) else {
            continue;
        };
        let mut v = trim_ows(rest);
        if let [b'"', inner @ .., b'"'] = v {
            v = inner;
        }
        return parse_decimal_u32(v);
    }
    Err(FieldError::Missing)
}

/// `NTS` notification sub type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Nts {
    /// `ssdp:alive`.
    Alive,
    /// `ssdp:byebye`.
    ByeBye,
    /// `ssdp:update`.
    Update,
    /// Anything else.
    Other,
}

/// Classifies an `NTS` value (ASCII case-insensitive).
pub fn parse_nts(v: &[u8]) -> Nts {
    if v.eq_ignore_ascii_case(b"ssdp:alive") {
        Nts::Alive
    } else if v.eq_ignore_ascii_case(b"ssdp:byebye") {
        Nts::ByeBye
    } else if v.eq_ignore_ascii_case(b"ssdp:update") {
        Nts::Update
    } else {
        Nts::Other
    }
}

/// `uuid:<device-UUID>[::<type>]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Usn<'a> {
    /// Text after `uuid:` and before `::`.
    pub uuid: &'a [u8],
    /// Text after `::`, e.g. `upnp:rootdevice` or a `urn:` type.
    pub suffix: Option<&'a [u8]>,
}

impl core::fmt::Debug for Usn<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Usn")
            .field("uuid_len", &self.uuid.len())
            .field("suffix_len", &self.suffix.map(<[u8]>::len))
            .finish()
    }
}

impl Usn<'_> {
    /// `true` if the UUID is in RFC 4122 text form (8-4-4-4-12 hex).
    pub fn uuid_is_canonical(&self) -> bool {
        is_uuid_text(self.uuid)
    }

    /// Checks the UDA relation between `USN` and `NT`/`ST`: for an `NT` of
    /// `uuid:X` the USN is exactly `uuid:X`; otherwise the USN suffix equals
    /// the `NT`/`ST` value (ASCII case-insensitive).
    pub fn matches_type(&self, nt: &[u8]) -> bool {
        if starts_with_ci(nt, b"uuid:") {
            self.suffix.is_none() && nt.get(5..).is_some_and(|u| u.eq_ignore_ascii_case(self.uuid))
        } else {
            self.suffix.is_some_and(|s| s.eq_ignore_ascii_case(nt))
        }
    }
}

/// Parses a `USN` value.
pub fn parse_usn(v: &[u8]) -> Result<Usn<'_>, FieldError> {
    if !starts_with_ci(v, b"uuid:") {
        return Err(FieldError::BadSyntax);
    }
    let rest = v.get(5..).unwrap_or(&[]);
    let (uuid, suffix) = match rest.windows(2).position(|w| w == b"::") {
        Some(i) => (
            rest.get(..i).unwrap_or(&[]),
            Some(rest.get(i + 2..).unwrap_or(&[])),
        ),
        None => (rest, None),
    };
    if uuid.is_empty() || suffix.is_some_and(<[u8]>::is_empty) {
        return Err(FieldError::BadSyntax);
    }
    Ok(Usn { uuid, suffix })
}

/// `true` for RFC 4122 §3 text form: 36 characters, hyphens at offsets 8,
/// 13, 18 and 23, hexadecimal digits elsewhere.
pub fn is_uuid_text(u: &[u8]) -> bool {
    u.len() == 36
        && u.iter().enumerate().all(|(i, &b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// URL scheme of a `LOCATION` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// `http`.
    Http,
    /// `https`.
    Https,
}

/// Host part of a `LOCATION` URL.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum UrlHost<'a> {
    /// Dotted-quad IPv4 literal (strict: four decimal parts, no leading zeros).
    Ipv4([u8; 4]),
    /// Bracketed IPv6 literal (contents only, not validated beyond
    /// hex digits, `:` and `.`; zone identifiers are rejected).
    Ipv6(&'a [u8]),
    /// Registered name (letters, digits, `-`, `.`).
    Name(&'a [u8]),
}

impl core::fmt::Debug for UrlHost<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Ipv4(_) => f.write_str("Ipv4(..)"),
            Self::Ipv6(h) => write!(f, "Ipv6(<{} octets>)", h.len()),
            Self::Name(h) => write!(f, "Name(<{} octets>)", h.len()),
        }
    }
}

/// A parsed `LOCATION` URL. The URL is never fetched by this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocationUrl<'a> {
    /// Scheme.
    pub scheme: Scheme,
    /// Host.
    pub host: UrlHost<'a>,
    /// Explicit port, if present.
    pub port: Option<u16>,
    /// Length of the path, query and fragment (zero if absent). The path
    /// itself is not exposed to keep URLs out of logs by default.
    pub path_len: usize,
}

/// Parses an absolute `http`/`https` URL as used in `LOCATION`
/// (RFC 3986 §3 subset). Userinfo is rejected.
pub fn parse_location(v: &[u8]) -> Result<LocationUrl<'_>, FieldError> {
    let (scheme, rest) = if starts_with_ci(v, b"http://") {
        (Scheme::Http, v.get(7..).unwrap_or(&[]))
    } else if starts_with_ci(v, b"https://") {
        (Scheme::Https, v.get(8..).unwrap_or(&[]))
    } else {
        return Err(FieldError::BadScheme);
    };
    let auth_end = rest
        .iter()
        .position(|&b| matches!(b, b'/' | b'?' | b'#'))
        .unwrap_or(rest.len());
    let authority = rest.get(..auth_end).unwrap_or(&[]);
    let path_len = rest.len().saturating_sub(auth_end);
    if authority.contains(&b'@') {
        return Err(FieldError::Userinfo);
    }
    if authority
        .iter()
        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || !b.is_ascii())
    {
        return Err(FieldError::BadSyntax);
    }
    let (host, port_text) = if authority.first() == Some(&b'[') {
        let close = authority
            .iter()
            .position(|&b| b == b']')
            .ok_or(FieldError::BadSyntax)?;
        let inner = authority.get(1..close).ok_or(FieldError::BadSyntax)?;
        let after = authority.get(close + 1..).unwrap_or(&[]);
        let port_text = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(&b":"[..]).ok_or(FieldError::BadSyntax)?)
        };
        if inner.is_empty()
            || !inner
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(FieldError::BadSyntax);
        }
        (UrlHost::Ipv6(inner), port_text)
    } else {
        let (h, p) = match authority.iter().rposition(|&b| b == b':') {
            Some(i) => (
                authority.get(..i).unwrap_or(&[]),
                Some(authority.get(i + 1..).unwrap_or(&[])),
            ),
            None => (authority, None),
        };
        if h.is_empty() {
            return Err(FieldError::BadSyntax);
        }
        let host = match parse_ipv4(h) {
            Some(a) => UrlHost::Ipv4(a),
            None => {
                let all_numeric = h.iter().all(|&b| b.is_ascii_digit() || b == b'.');
                let name_chars = h
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
                if all_numeric || !name_chars {
                    return Err(FieldError::BadSyntax);
                }
                UrlHost::Name(h)
            }
        };
        (host, p)
    };
    let port = match port_text {
        None => None,
        Some(p) => {
            let n = parse_decimal_u32(p).map_err(|_| FieldError::BadPort)?;
            let n = u16::try_from(n).map_err(|_| FieldError::BadPort)?;
            if n == 0 {
                return Err(FieldError::BadPort);
            }
            Some(n)
        }
    };
    Ok(LocationUrl {
        scheme,
        host,
        port,
        path_len,
    })
}

/// Strict dotted-quad IPv4 parser: exactly four parts of 1–3 decimal digits,
/// each ≤ 255, no leading zeros (avoids octal ambiguity).
pub fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split(|&b| b == b'.');
    for slot in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty()
            || p.len() > 3
            || !p.iter().all(u8::is_ascii_digit)
            || (p.len() > 1 && p.first() == Some(&b'0'))
        {
            return None;
        }
        let v = p
            .iter()
            .fold(0u16, |acc, &d| acc * 10 + u16::from(d - b'0'));
        *slot = u8::try_from(v).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Address class of an IPv4 literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Ipv4Class {
    /// 0.0.0.0/8 ("this network", RFC 1122 §3.2.1.3).
    Unspecified,
    /// 127.0.0.0/8 (RFC 1122 §3.2.1.3).
    Loopback,
    /// 10/8, 172.16/12, 192.168/16 (RFC 1918).
    Private,
    /// 169.254/16 (RFC 3927).
    LinkLocal,
    /// 100.64/10 shared address space (RFC 6598).
    SharedCgnat,
    /// 224/4 (RFC 5771).
    Multicast,
    /// 255.255.255.255 (RFC 919).
    Broadcast,
    /// Everything else (including documentation ranges).
    Public,
}

impl Ipv4Class {
    /// Private, loopback or link-local: the ranges a LAN device description
    /// is normally served from.
    pub fn is_private_scope(self) -> bool {
        matches!(self, Self::Private | Self::Loopback | Self::LinkLocal)
    }
}

/// Classifies an IPv4 address.
pub fn classify_ipv4(a: [u8; 4]) -> Ipv4Class {
    match a {
        [0, ..] => Ipv4Class::Unspecified,
        [127, ..] => Ipv4Class::Loopback,
        [10, ..] => Ipv4Class::Private,
        [172, b, ..] if (16..=31).contains(&b) => Ipv4Class::Private,
        [192, 168, ..] => Ipv4Class::Private,
        [169, 254, ..] => Ipv4Class::LinkLocal,
        [100, b, ..] if (64..=127).contains(&b) => Ipv4Class::SharedCgnat,
        [255, 255, 255, 255] => Ipv4Class::Broadcast,
        [224..=239, ..] => Ipv4Class::Multicast,
        _ => Ipv4Class::Public,
    }
}

/// `true` if a `SERVER`/`USER-AGENT` value contains a `UPnP/x.y` product
/// token (UDA 2.0 clause 1 product-token format). Examines at most
/// [`MAX_SERVER_TOKENS`] tokens.
pub fn server_has_upnp_token(v: &[u8]) -> bool {
    v.split(|&b| b == b' ' || b == b'\t')
        .take(MAX_SERVER_TOKENS)
        .any(|t| t.len() > 5 && starts_with_ci(t, b"UPnP/"))
}

/// `true` if a `HOST` value is the SSDP multicast address
/// (239.255.255.250, or an `FF0x::C` IPv6 scope) with optional port 1900.
pub fn is_multicast_host(v: &[u8]) -> bool {
    let host = v.strip_suffix(&b":1900"[..]).unwrap_or(v);
    if host.eq_ignore_ascii_case(b"239.255.255.250") {
        return true;
    }
    const SCOPES: [&[u8]; 4] = [b"[ff02::c]", b"[ff05::c]", b"[ff08::c]", b"[ff0e::c]"];
    SCOPES.iter().any(|h| host.eq_ignore_ascii_case(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_boundaries() {
        assert_eq!(parse_decimal_u32(b"0"), Ok(0));
        assert_eq!(parse_decimal_u32(b"4294967295"), Ok(u32::MAX));
        assert_eq!(parse_decimal_u32(b"4294967296"), Err(FieldError::BadNumber));
        assert_eq!(parse_decimal_u32(b"00000000001"), Err(FieldError::BadNumber), "11 digits");
        assert_eq!(parse_decimal_u32(b""), Err(FieldError::BadNumber));
        assert_eq!(parse_decimal_u32(b"-1"), Err(FieldError::BadNumber));
        assert_eq!(parse_decimal_u32(b" 1"), Err(FieldError::BadNumber));
    }

    #[test]
    fn max_age_variants() {
        assert_eq!(parse_max_age(b"max-age=1800"), Ok(1800));
        assert_eq!(parse_max_age(b"no-cache, MAX-AGE = 60"), Ok(60));
        assert_eq!(parse_max_age(b"max-age=\"120\""), Ok(120));
        assert_eq!(parse_max_age(b"no-cache"), Err(FieldError::Missing));
        assert_eq!(parse_max_age(b"max-age="), Err(FieldError::BadNumber));
        assert_eq!(parse_max_age(b"max-age=abc"), Err(FieldError::BadNumber));
        assert_eq!(parse_max_age(b"max-agex=5"), Err(FieldError::Missing));
    }

    #[test]
    fn nts_values() {
        assert_eq!(parse_nts(b"ssdp:alive"), Nts::Alive);
        assert_eq!(parse_nts(b"SSDP:BYEBYE"), Nts::ByeBye);
        assert_eq!(parse_nts(b"ssdp:update"), Nts::Update);
        assert_eq!(parse_nts(b"ssdp:discover"), Nts::Other);
    }

    const UUID: &[u8] = b"00000000-0000-4000-8000-000000000001";

    #[test]
    fn usn_forms() {
        let u = parse_usn(b"uuid:00000000-0000-4000-8000-000000000001::upnp:rootdevice").unwrap();
        assert_eq!(u.uuid, UUID);
        assert_eq!(u.suffix, Some(&b"upnp:rootdevice"[..]));
        assert!(u.uuid_is_canonical());
        assert!(u.matches_type(b"upnp:rootdevice"));
        assert!(!u.matches_type(b"urn:schemas-upnp-org:device:Basic:1"));

        let bare = parse_usn(b"UUID:00000000-0000-4000-8000-000000000001").unwrap();
        assert_eq!(bare.suffix, None);
        assert!(bare.matches_type(b"uuid:00000000-0000-4000-8000-000000000001"));
        assert!(!bare.matches_type(b"upnp:rootdevice"));

        assert_eq!(parse_usn(b"foo").unwrap_err(), FieldError::BadSyntax);
        assert_eq!(parse_usn(b"uuid:").unwrap_err(), FieldError::BadSyntax);
        assert_eq!(parse_usn(b"uuid:abc::").unwrap_err(), FieldError::BadSyntax);
        assert!(!parse_usn(b"uuid:abc").unwrap().uuid_is_canonical());
    }

    #[test]
    fn uuid_text_rules() {
        assert!(is_uuid_text(UUID));
        assert!(!is_uuid_text(b"00000000-0000-4000-8000-00000000000"));
        assert!(!is_uuid_text(b"00000000+0000-4000-8000-000000000001"));
        assert!(!is_uuid_text(b"g0000000-0000-4000-8000-000000000001"));
    }

    #[test]
    fn location_parsing() {
        let l = parse_location(b"http://192.168.1.20:8080/desc.xml").unwrap();
        assert_eq!(l.scheme, Scheme::Http);
        assert_eq!(l.host, UrlHost::Ipv4([192, 168, 1, 20]));
        assert_eq!(l.port, Some(8080));
        assert_eq!(l.path_len, 9);

        let l = parse_location(b"HTTPS://device.local/d").unwrap();
        assert_eq!(l.scheme, Scheme::Https);
        assert_eq!(l.host, UrlHost::Name(b"device.local"));
        assert_eq!(l.port, None);

        let l = parse_location(b"http://[fe80::1]:80/").unwrap();
        assert_eq!(l.host, UrlHost::Ipv6(b"fe80::1"));
        assert_eq!(l.port, Some(80));

        assert_eq!(parse_location(b"ftp://192.0.2.1/").unwrap_err(), FieldError::BadScheme);
        assert_eq!(parse_location(b"http://user@192.0.2.1/").unwrap_err(), FieldError::Userinfo);
        assert_eq!(parse_location(b"http://192.0.2.1:0/").unwrap_err(), FieldError::BadPort);
        assert_eq!(parse_location(b"http://192.0.2.1:65536/").unwrap_err(), FieldError::BadPort);
        assert_eq!(parse_location(b"http://192.0.2.1:65535/").unwrap().port, Some(65535));
        assert_eq!(parse_location(b"http:///x").unwrap_err(), FieldError::BadSyntax);
        assert_eq!(parse_location(b"http://999.1.1.1/").unwrap_err(), FieldError::BadSyntax);
        assert_eq!(parse_location(b"http://[fe80::1%25eth0]/").unwrap_err(), FieldError::BadSyntax);
        assert_eq!(parse_location(b"http://a b/").unwrap_err(), FieldError::BadSyntax);
    }

    #[test]
    fn ipv4_strictness() {
        assert_eq!(parse_ipv4(b"10.0.0.1"), Some([10, 0, 0, 1]));
        assert_eq!(parse_ipv4(b"255.255.255.255"), Some([255; 4]));
        assert_eq!(parse_ipv4(b"256.0.0.1"), None);
        assert_eq!(parse_ipv4(b"010.0.0.1"), None);
        assert_eq!(parse_ipv4(b"1.2.3"), None);
        assert_eq!(parse_ipv4(b"1.2.3.4.5"), None);
        assert_eq!(parse_ipv4(b"1..3.4"), None);
    }

    #[test]
    fn ipv4_classes() {
        assert_eq!(classify_ipv4([10, 1, 2, 3]), Ipv4Class::Private);
        assert_eq!(classify_ipv4([172, 15, 0, 1]), Ipv4Class::Public);
        assert_eq!(classify_ipv4([172, 16, 0, 1]), Ipv4Class::Private);
        assert_eq!(classify_ipv4([172, 31, 255, 255]), Ipv4Class::Private);
        assert_eq!(classify_ipv4([172, 32, 0, 1]), Ipv4Class::Public);
        assert_eq!(classify_ipv4([192, 168, 0, 1]), Ipv4Class::Private);
        assert_eq!(classify_ipv4([169, 254, 1, 1]), Ipv4Class::LinkLocal);
        assert_eq!(classify_ipv4([127, 0, 0, 1]), Ipv4Class::Loopback);
        assert_eq!(classify_ipv4([100, 64, 0, 1]), Ipv4Class::SharedCgnat);
        assert_eq!(classify_ipv4([100, 128, 0, 1]), Ipv4Class::Public);
        assert_eq!(classify_ipv4([239, 255, 255, 250]), Ipv4Class::Multicast);
        assert_eq!(classify_ipv4([255, 255, 255, 255]), Ipv4Class::Broadcast);
        assert_eq!(classify_ipv4([0, 0, 0, 0]), Ipv4Class::Unspecified);
        assert_eq!(classify_ipv4([203, 0, 113, 5]), Ipv4Class::Public);
        assert!(Ipv4Class::LinkLocal.is_private_scope());
        assert!(!Ipv4Class::SharedCgnat.is_private_scope());
    }

    #[test]
    fn server_and_host_helpers() {
        assert!(server_has_upnp_token(b"SynthOS/1.0 UPnP/2.0 Synth/0.1"));
        assert!(server_has_upnp_token(b"SynthOS/1.0 upnp/1.0 Synth/0.1"));
        assert!(!server_has_upnp_token(b"SynthOS/1.0 Synth/0.1"));
        assert!(!server_has_upnp_token(b"UPnP/"));
        assert!(is_multicast_host(b"239.255.255.250:1900"));
        assert!(is_multicast_host(b"239.255.255.250"));
        assert!(is_multicast_host(b"[FF02::C]:1900"));
        assert!(!is_multicast_host(b"192.168.1.20:1900"));
    }
}
