//! Values of the configuration file.

use core::net::IpAddr;

use crate::prefix::{address_bits, Family, Prefix};

/// Why a value was refused. Carries nothing of the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueError {
    Malformed,
    OutOfRange,
}

/// Decimal digits only: no sign, no leading zeros, no spaces. The manual pages do
/// not say how those are read.
pub(crate) fn decimal(text: &str) -> Result<u32, ValueError> {
    let is_number = !text.is_empty() && text.bytes().all(|digit| digit.is_ascii_digit());
    if !is_number || (text.len() > 1 && text.starts_with('0')) {
        return Err(ValueError::Malformed);
    }
    // Only digits, so the number is too large.
    text.parse().map_err(|_| ValueError::OutOfRange)
}

/// A number from 0 to 65535.
pub(crate) fn number_16(text: &str) -> Result<u16, ValueError> {
    u16::try_from(decimal(text)?).map_err(|_| ValueError::OutOfRange)
}

/// Seconds, 0 for off.
pub(crate) fn keepalive(text: &str) -> Result<u16, ValueError> {
    if text == "off" {
        Ok(0)
    } else {
        number_16(text)
    }
}

/// Checks a mark: `off`, decimal, or hexadecimal after `0x`.
pub(crate) fn check_mark(text: &str) -> Result<(), ValueError> {
    if text == "off" {
        return Ok(());
    }
    let Some(digits) = text.strip_prefix("0x") else {
        return decimal(text).map(|_| ());
    };
    if digits.is_empty() || !digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
        return Err(ValueError::Malformed);
    }
    match u32::from_str_radix(digits, 16) {
        Ok(_) => Ok(()),
        Err(_) => Err(ValueError::OutOfRange),
    }
}

/// An address with or without a length. Without one it is a single address, and
/// the second value is `false`.
pub(crate) fn prefix(text: &str) -> Result<(Prefix, bool), ValueError> {
    let (address, len) = match text.split_once('/') {
        Some((address, len)) => (address, Some(len)),
        None => (text, None),
    };
    let address: IpAddr = address.parse().map_err(|_| ValueError::Malformed)?;
    let Some(len) = len else {
        return Ok((Prefix::host(address), false));
    };
    let len = u8::try_from(decimal(len)?).map_err(|_| ValueError::OutOfRange)?;
    match Prefix::new(address, len) {
        Ok(prefix) => Ok((prefix, true)),
        Err(_) => Err(ValueError::OutOfRange),
    }
}

/// An entry of `DNS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DnsEntry {
    Server,
    SearchDomain,
    /// Looks like an address but is none.
    NotAnAddress,
    Malformed,
}

pub(crate) fn dns_entry(text: &str) -> DnsEntry {
    if text.parse::<IpAddr>().is_ok() {
        DnsEntry::Server
    } else if text.contains(':') || ends_in_number(text) {
        DnsEntry::NotAnAddress
    } else if is_host_name(text) {
        DnsEntry::SearchDomain
    } else {
        DnsEntry::Malformed
    }
}

/// Host part of an endpoint. The name is not kept.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum Host {
    Address(Family, u128),
    Name,
}

/// Why an endpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndpointError {
    Malformed,
    PortMissing,
    PortOutOfRange,
    /// An IPv6 address without brackets. Its last group may be the port.
    BareIpv6,
    /// An address that cannot be a peer.
    Unusable,
}

/// Reads `host:port` or `[IPv6 address]:port`.
pub(crate) fn endpoint(text: &str) -> Result<Host, EndpointError> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (address, after) = rest.split_once(']').ok_or(EndpointError::Malformed)?;
        let address = match address.split_once('%') {
            // The zone of a link-local address.
            Some((address, zone)) if is_zone(zone) => address,
            Some(_) => return Err(EndpointError::Malformed),
            None => address,
        };
        if !matches!(address.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
            return Err(EndpointError::Malformed);
        }
        if after.is_empty() {
            return Err(EndpointError::PortMissing);
        }
        let port = after.strip_prefix(':').ok_or(EndpointError::Malformed)?;
        (address, port)
    } else {
        if text.parse::<IpAddr>().is_ok_and(|address| address.is_ipv6()) {
            return Err(EndpointError::BareIpv6);
        }
        let (host, port) = text.rsplit_once(':').ok_or(EndpointError::PortMissing)?;
        if host.contains(':') {
            return Err(match host.parse::<IpAddr>() {
                Ok(_) => EndpointError::BareIpv6,
                Err(_) => EndpointError::Malformed,
            });
        }
        (host, port)
    };
    if port.is_empty() {
        return Err(EndpointError::PortMissing);
    }
    match number_16(port) {
        Ok(port) => endpoint_from_parts(host, port),
        Err(ValueError::Malformed) => Err(EndpointError::Malformed),
        Err(ValueError::OutOfRange) => Err(EndpointError::PortOutOfRange),
    }
}

/// Checks a host, given as a name or an address without brackets, and a port.
pub(crate) fn endpoint_from_parts(host: &str, port: u16) -> Result<Host, EndpointError> {
    if port == 0 {
        return Err(EndpointError::PortOutOfRange);
    }
    if let Ok(address) = host.parse::<IpAddr>() {
        // ::ffff:192.0.2.1 stands for 192.0.2.1.
        let address = address.to_canonical();
        let is_broadcast = matches!(address, IpAddr::V4(address) if address.is_broadcast());
        if address.is_unspecified() || address.is_multicast() || is_broadcast {
            return Err(EndpointError::Unusable);
        }
        let (family, bits) = address_bits(address);
        return Ok(Host::Address(family, bits));
    }
    if is_host_name(host) && !ends_in_number(host) {
        Ok(Host::Name)
    } else {
        Err(EndpointError::Malformed)
    }
}

fn is_zone(zone: &str) -> bool {
    !zone.is_empty()
        && zone
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

/// Letters, digits, `-` and `_` in labels of 1 to 63 bytes, at most 253 in all.
/// One dot may follow. International names must be written in their ASCII form.
fn is_host_name(text: &str) -> bool {
    let text = text.strip_suffix('.').unwrap_or(text);
    text.len() <= 253
        && text.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

/// `true` if the last label is a number, as in `10.0.0.256`, `10.1` or
/// `0x7f.1`. Such text is a mistyped address or an old way to write one, never a
/// public name.
fn ends_in_number(text: &str) -> bool {
    let text = text.strip_suffix('.').unwrap_or(text);
    let label = text.rsplit('.').next().unwrap_or(text);
    let is_hexadecimal = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|digit| digit.is_ascii_hexdigit()));
    let is_decimal = !label.is_empty() && label.bytes().all(|digit| digit.is_ascii_digit());
    is_decimal || is_hexadecimal
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    const MALFORMED: ValueError = ValueError::Malformed;
    const OUT_OF_RANGE: ValueError = ValueError::OutOfRange;

    #[test]
    fn decimal_numbers() {
        for number in [0, 1, 10, 65_535, 65_536, u32::MAX] {
            assert_eq!(decimal(&number.to_string()), Ok(number));
        }
        assert_eq!(decimal("4294967296"), Err(OUT_OF_RANGE));
        for text in ["", " 1", "1 ", "+1", "-1", "01", "00", "0x10", "1.0", "x"] {
            assert_eq!(decimal(text), Err(MALFORMED), "{text:?}");
        }
    }

    #[test]
    fn ports_and_keepalive() {
        assert_eq!(number_16("65535"), Ok(65_535));
        assert_eq!(number_16("65536"), Err(OUT_OF_RANGE));
        assert_eq!(keepalive("off"), Ok(0));
        assert_eq!(keepalive("25"), Ok(25));
        assert_eq!(keepalive("Off"), Err(MALFORMED));
        assert_eq!(number_16("off"), Err(MALFORMED));
    }

    #[test]
    fn marks() {
        for text in ["off", "0", "51820", "0xca6c", "0xFFFFFFFF", "4294967295"] {
            assert_eq!(check_mark(text), Ok(()), "{text}");
        }
        assert_eq!(check_mark("0x100000000"), Err(OUT_OF_RANGE));
        assert_eq!(check_mark("4294967296"), Err(OUT_OF_RANGE));
        for text in ["", "0x", "0X10", "ca6c", "0x+1", "OFF"] {
            assert_eq!(check_mark(text), Err(MALFORMED), "{text}");
        }
    }

    #[test]
    fn prefixes() {
        let (network, has_len) = prefix("192.0.2.0/24").unwrap();
        assert!(has_len);
        assert_eq!((network.family, network.len), (Family::V4, 24));
        let (single, has_len) = prefix("2001:db8::1").unwrap();
        assert!(!has_len);
        assert_eq!((single.family, single.len), (Family::V6, 128));
        for text in ["192.0.2.0/33", "::/129", "::/256", "::/99999999999"] {
            assert_eq!(prefix(text), Err(OUT_OF_RANGE), "{text}");
        }
        for text in [
            "",
            "/24",
            "192.0.2.0/",
            "192.0.2.0/024",
            "192.0.2.0/24/24",
            "192.0.2.0/255.255.255.0",
            "192.0.2.0 /24",
            "192.0.2/24",
            "192.0.02.0/24",
            "192.0.2.256/32",
            "+192.0.2.0/24",
            "-192.0.2.0/24",
            "fe80::1%2/64",
            "0.0.0.0/O",
            "example.com",
        ] {
            assert_eq!(prefix(text), Err(MALFORMED), "{text:?}");
        }
    }

    #[test]
    fn dns_entries() {
        for text in ["192.0.2.1", "2001:db8::1"] {
            assert_eq!(dns_entry(text), DnsEntry::Server);
        }
        for text in ["example.com", "home.arpa.", "lan", "1and1.example"] {
            assert_eq!(dns_entry(text), DnsEntry::SearchDomain, "{text}");
        }
        for text in ["192.0.2.256", "192.0.2", "8.8.8.8.8", "2001:db8:::1", "192.0.2.1:53"] {
            assert_eq!(dns_entry(text), DnsEntry::NotAnAddress, "{text}");
        }
        for text in ["192.0.2.1/32", "a b", "https//x", "-a", "a..b", "."] {
            assert_eq!(dns_entry(text), DnsEntry::Malformed, "{text}");
        }
    }

    #[test]
    fn endpoints() {
        // 192.0.2.1 is 0xC0000201.
        let v4 = Host::Address(Family::V4, 0xC000_0201 << 96);
        assert_eq!(endpoint("192.0.2.1:51820"), Ok(v4));
        let v6 = Host::Address(Family::V6, (0x2001_0db8 << 96) | 1);
        assert_eq!(endpoint("[2001:db8::1]:51820"), Ok(v6));
        assert_eq!(endpoint("[::ffff:192.0.2.1]:51820"), Ok(v4));
        assert!(matches!(endpoint("[fe80::1%2]:1"), Ok(Host::Address(..))));
        for text in ["vpn.example.com:51820", "gateway:1", "a.example.:65535"] {
            assert_eq!(endpoint(text), Ok(Host::Name), "{text}");
        }
        for (text, error) in [
            ("192.0.2.1", EndpointError::PortMissing),
            ("192.0.2.1:", EndpointError::PortMissing),
            ("vpn.example.com", EndpointError::PortMissing),
            ("[2001:db8::1]", EndpointError::PortMissing),
            ("[2001:db8::1]:", EndpointError::PortMissing),
            ("192.0.2.1:0", EndpointError::PortOutOfRange),
            ("192.0.2.1:65536", EndpointError::PortOutOfRange),
            ("2001:db8::1:51820", EndpointError::BareIpv6),
            ("2001:db8::1", EndpointError::BareIpv6),
            ("1:2:3:4:5:6:7:8:51820", EndpointError::BareIpv6),
            ("0.0.0.0:51820", EndpointError::Unusable),
            ("[::]:51820", EndpointError::Unusable),
            ("224.0.0.1:51820", EndpointError::Unusable),
            ("[ff02::1]:51820", EndpointError::Unusable),
            ("255.255.255.255:51820", EndpointError::Unusable),
            ("", EndpointError::PortMissing),
            (":51820", EndpointError::Malformed),
            ("192.0.2.1:http", EndpointError::Malformed),
            ("192.0.2.1:051820", EndpointError::Malformed),
            ("192.0.2.1 :51820", EndpointError::Malformed),
            ("192.0.2.256:51820", EndpointError::Malformed),
            ("192.0.2:51820", EndpointError::Malformed),
            ("0x7f.0x1:51820", EndpointError::Malformed),
            ("[192.0.2.1]:51820", EndpointError::Malformed),
            ("[vpn.example.com]:51820", EndpointError::Malformed),
            ("[2001:db8::1:51820", EndpointError::Malformed),
            ("[2001:db8::1]51820", EndpointError::Malformed),
            ("[fe80::1%]:51820", EndpointError::Malformed),
            ("udp://192.0.2.1:51820", EndpointError::Malformed),
            ("vpn_.-example:51820", EndpointError::Malformed),
        ] {
            assert_eq!(endpoint(text), Err(error), "{text:?}");
        }
    }

    #[test]
    fn host_name_lengths() {
        let label = "a".repeat(63);
        assert!(is_host_name(&label));
        assert!(!is_host_name(&"a".repeat(64)));
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253.
        let longest = [&label[..], &label[..], &label[..], &label[..61]].join(".");
        assert_eq!(longest.len(), 253);
        assert!(is_host_name(&longest));
        assert!(is_host_name(&std::format!("{longest}.")));
        assert!(!is_host_name(&std::format!("{longest}a")));
        assert!(!is_host_name(""));
    }
}
