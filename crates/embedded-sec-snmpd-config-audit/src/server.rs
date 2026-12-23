//! Addresses and small values of the agent's own settings.

use core::net::IpAddr;

use crate::text::{Fields, Short, Words};

/// Where the agent waits for requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Listen {
    /// A Unix socket.
    Socket,
    Loopback,
    /// One address or one interface.
    Address,
    /// All addresses of a family.
    Everywhere,
    /// A host name, another transport, or a mistake.
    Unclear,
}

/// One entry of `agentaddress` or `agentXSocket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Endpoint {
    pub listen: Listen,
    pub is_tcp: bool,
    pub port: Option<u16>,
}

/// `true` for `none`, which ends the list of addresses.
pub(crate) fn is_none(entry: &[u8]) -> bool {
    entry.get(..4).is_some_and(|start| start.eq_ignore_ascii_case(b"none"))
}

/// Reads one entry.
pub(crate) fn endpoint(entry: &[u8]) -> Endpoint {
    let unclear = Endpoint {
        listen: Listen::Unclear,
        is_tcp: false,
        port: None,
    };
    let copy = Short::copy(entry.iter().copied());
    let Some(text) = copy.as_ref().and_then(Short::as_str) else {
        return unclear;
    };
    let named = text
        .split_once(':')
        .and_then(|(name, target)| Some((transport(name)?, target)));
    let (transport, target) = match named {
        Some(named) => named,
        None if text.starts_with('/') => (Transport::Unix, text),
        None => (Transport::Udp, text),
    };
    match transport {
        Transport::Unix => Endpoint {
            listen: Listen::Socket,
            ..unclear
        },
        Transport::Other => unclear,
        Transport::Udp | Transport::Tcp => {
            let (listen, port) = ip_target(target).unwrap_or((Listen::Unclear, None));
            Endpoint {
                listen,
                is_tcp: transport == Transport::Tcp,
                port,
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Udp,
    Tcp,
    Unix,
    Other,
}

fn transport(name: &str) -> Option<Transport> {
    const NAMES: [(&str, Transport); 21] = [
        ("udp", Transport::Udp),
        ("udpshared", Transport::Udp),
        ("udp6", Transport::Udp),
        ("ipv6", Transport::Udp),
        ("udpv6", Transport::Udp),
        ("udpipv6", Transport::Udp),
        ("tcp", Transport::Tcp),
        ("tcp6", Transport::Tcp),
        ("tcpv6", Transport::Tcp),
        ("tcpipv6", Transport::Tcp),
        ("unix", Transport::Unix),
        ("ssh", Transport::Other),
        ("dtlsudp", Transport::Other),
        ("dtls", Transport::Other),
        ("tlstcp", Transport::Other),
        ("tls", Transport::Other),
        ("aal5pvc", Transport::Other),
        ("pvc", Transport::Other),
        ("ipx", Transport::Other),
        ("std", Transport::Other),
        ("alias", Transport::Other),
    ];
    NAMES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, transport)| *transport)
}

/// Reads `[ADDRESS][@INTERFACE][:PORT]` or `PORT`. `None` if it is malformed.
fn ip_target(text: &str) -> Option<(Listen, Option<u16>)> {
    if is_number(text) {
        return Some((Listen::Everywhere, Some(text.parse().ok()?)));
    }
    let (address, rest) = if let Some(text) = text.strip_prefix('[') {
        text.split_once(']')?
    } else if text.starts_with(':') && !text.starts_with("::") {
        ("", text)
    } else if let Some(at) = text.find('@') {
        text.split_at(at)
    } else {
        // More than one colon belongs to an IPv6 address.
        match text.find(':') {
            Some(colon) if text.rfind(':') == Some(colon) => text.split_at(colon),
            _ => (text, ""),
        }
    };
    let (has_interface, rest) = match rest.strip_prefix('@') {
        Some(name) => (true, name.find(':').map_or("", |colon| name.split_at(colon).1)),
        None => (false, rest),
    };
    let port = match rest.strip_prefix(':') {
        Some(port) if is_number(port) => Some(port.parse().ok()?),
        None if rest.is_empty() => None,
        _ => return None,
    };
    let listen = if address.is_empty() {
        Listen::Everywhere
    } else if address.eq_ignore_ascii_case("localhost") {
        Listen::Loopback
    } else {
        let address = address.split('%').next().unwrap_or_default();
        match address.parse::<IpAddr>().map(|address| address.to_canonical()) {
            Ok(address) if address.is_unspecified() => Listen::Everywhere,
            Ok(address) if address.is_loopback() => Listen::Loopback,
            Ok(_) => Listen::Address,
            Err(_) => Listen::Unclear,
        }
    };
    let is_limited = listen == Listen::Everywhere && has_interface;
    Some((if is_limited { Listen::Address } else { listen }, port))
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// Reads `master`: whether AgentX is on. `None` if the value is not a known one. snmpd
/// takes such text as 0, off, also if a comment follows a good value.
pub(crate) fn master(value: &[u8]) -> Option<bool> {
    match value {
        b"agentx" | b"all" | b"yes" | b"on" => return Some(true),
        b"no" | b"off" => return Some(false),
        _ => {}
    }
    let value = value.strip_prefix(b"+").unwrap_or(value);
    if !value.first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    match number(value, 10) {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// `true` if `agentXPerms` lets every local user write to the socket.
pub(crate) fn is_writable_by_all(rest: &[u8]) -> bool {
    Fields { rest }
        .next()
        .and_then(|word| Short::copy(word.bytes()))
        .and_then(|copy| copy.as_str().map(permissions))
        .is_some_and(|permissions| permissions & 0o002 != 0)
}

/// An octal number, which can have a sign: `-1` stands for all permissions.
fn permissions(text: &str) -> u32 {
    match text.strip_prefix('-') {
        Some(digits) => number(digits.as_bytes(), 8).wrapping_neg(),
        None => number(text.strip_prefix('+').unwrap_or(text).as_bytes(), 8),
    }
}

/// `true` if `override` has an OID, a type and, except for `null`, a value. Whether
/// they are known is not checked.
pub(crate) fn is_override(rest: &[u8]) -> bool {
    let mut words = Words::new(rest);
    let oid = match words.next() {
        Some(word) if word.is("-rw") => words.next(),
        word => word,
    };
    let has_type = words
        .next()
        .is_some_and(|kind| kind.is("null") || !words.is_finished());
    oid.is_some() && has_type
}

/// The digits at the start.
fn number(text: &[u8], base: u32) -> u32 {
    text.iter()
        .map_while(|byte| char::from(*byte).to_digit(base))
        .fold(0_u32, |value, digit| value.saturating_mul(base).saturating_add(digit))
}

/// Reads a switch. `None` if snmpd refuses the value.
pub(crate) fn boolean(rest: &[u8]) -> Option<bool> {
    let word = Fields { rest }.next()?;
    if word.is_ignoring_case("yes") || word.is_ignoring_case("true") {
        Some(true)
    } else if word.is_ignoring_case("no") || word.is_ignoring_case("false") {
        Some(false)
    } else {
        let copy = Short::copy(word.bytes())?;
        match copy.as_str()?.parse::<i64>() {
            Ok(0) => Some(false),
            Ok(1) => Some(true),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints() {
        let cases = [
            ("", Listen::Everywhere, false, None),
            ("161", Listen::Everywhere, false, Some(161)),
            ("udp:161", Listen::Everywhere, false, Some(161)),
            ("UDP::1161", Listen::Everywhere, false, Some(1161)),
            ("udp6:161", Listen::Everywhere, false, Some(161)),
            ("udp6:[::]:161", Listen::Everywhere, false, Some(161)),
            ("0.0.0.0", Listen::Everywhere, false, None),
            ("udp6:[::ffff:0.0.0.0]:161", Listen::Everywhere, false, Some(161)),
            ("tcp:161", Listen::Everywhere, true, Some(161)),
            ("tcp6:[2001:db8::1]:161", Listen::Address, true, Some(161)),
            ("192.0.2.1", Listen::Address, false, None),
            ("udp:192.0.2.1:1161", Listen::Address, false, Some(1161)),
            ("udp:@eth0:161", Listen::Address, false, Some(161)),
            ("udp:0.0.0.0@eth0", Listen::Address, false, None),
            ("udp6:fe80::1%eth0", Listen::Address, false, None),
            ("127.0.0.1:161", Listen::Loopback, false, Some(161)),
            ("udp6:[::1]:161", Listen::Loopback, false, Some(161)),
            ("udp6:::1", Listen::Loopback, false, None),
            ("localhost", Listen::Loopback, false, None),
            ("unix:/run/snmpd.sock", Listen::Socket, false, None),
            ("/run/snmpd.sock", Listen::Socket, false, None),
            ("gateway:161", Listen::Unclear, false, Some(161)),
            ("127.0.0.1 # local", Listen::Unclear, false, None),
            (" udp6:161", Listen::Unclear, false, Some(161)),
            ("udp:127.0.0.1:snmp", Listen::Unclear, false, None),
            ("udp:127.0.0.1:65536", Listen::Unclear, false, None),
            ("udp:[::1", Listen::Unclear, false, None),
            ("tlstcp:10161", Listen::Unclear, false, None),
        ];
        for (text, listen, is_tcp, port) in cases {
            let expected = Endpoint {
                listen,
                is_tcp,
                port,
            };
            assert_eq!(endpoint(text.as_bytes()), expected, "{text}");
        }
        assert_eq!(endpoint(&[b'1'; 200]).listen, Listen::Unclear);
        assert_eq!(endpoint(b"\xFF").listen, Listen::Unclear);
        assert!(is_none(b"none") && is_none(b"Nonesuch") && !is_none(b"non"));
    }

    #[test]
    fn switches() {
        for (value, expected) in [
            ("agentx", Some(true)),
            ("on", Some(true)),
            ("1", Some(true)),
            ("+1", Some(true)),
            ("off", Some(false)),
            ("0", Some(false)),
            ("1 # comment", Some(true)),
            ("AgentX", None),
            ("agentx # comment", None),
            ("2", None),
            ("-1", None),
        ] {
            assert_eq!(master(value.as_bytes()), expected, "{value}");
        }
        for (value, expected) in [
            ("Yes", Some(true)),
            ("true # all", Some(true)),
            ("1", Some(true)),
            ("NO", Some(false)),
            ("0", Some(false)),
            ("2", None),
            ("on", None),
        ] {
            assert_eq!(boolean(value.as_bytes()), expected, "{value}");
        }
    }

    #[test]
    fn permissions() {
        for open in ["0777", "777 0755 snmp", "666", "2", "+777", "-1"] {
            assert!(is_writable_by_all(open.as_bytes()), "{open}");
        }
        for closed in ["0770", "660 0755", "775", "x", "0", "-0"] {
            assert!(!is_writable_by_all(closed.as_bytes()), "{closed}");
        }
    }

    #[test]
    fn overrides() {
        for good in [".1.3.6.1.4 integer 1", "-rw .1.3.6.1.4 octet_str \"\"", ".1.3.6.1.4 null"] {
            assert!(is_override(good.as_bytes()), "{good}");
        }
        for refused in ["-rw", ".1.3.6.1.4", ".1.3.6.1.4 integer", "-rw .1.3.6.1.4 integer # 1"] {
            assert!(!is_override(refused.as_bytes()), "{refused}");
        }
    }
}
