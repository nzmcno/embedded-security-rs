//! JSON Lines export through `core::fmt::Write`, with escaping and optional
//! address redaction.

use core::fmt::{self, Write};
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::inventory::Inventory;
use crate::record::ServiceRecord;

/// How host addresses are written on export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum AddressRedaction {
    /// Full address (no redaction).
    #[default]
    None,
    /// Keep only the leading prefix bits and zero the rest; the address is
    /// written in CIDR form (`192.0.2.0/24`, `2001:db8::/32`). Values above
    /// 32 (IPv4) or 128 (IPv6) are clamped.
    Prefix {
        /// Prefix length kept for IPv4 addresses.
        v4_bits: u8,
        /// Prefix length kept for IPv6 addresses.
        v6_bits: u8,
    },
}

/// Export options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ExportOptions {
    /// Address redaction mode.
    pub address: AddressRedaction,
    /// Include banner text (`false` writes `null`). Banners may contain host
    /// names, tokens or other sensitive content.
    pub include_banner: bool,
}

impl ExportOptions {
    /// Full addresses, banners included.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            address: AddressRedaction::None,
            include_banner: true,
        }
    }

    /// Privacy-preserving preset: IPv4 `/24`, IPv6 `/48`, banners omitted.
    #[must_use]
    pub const fn redacted() -> Self {
        Self {
            address: AddressRedaction::Prefix {
                v4_bits: 24,
                v6_bits: 48,
            },
            include_banner: false,
        }
    }

    /// Sets the address redaction mode.
    #[must_use]
    pub const fn with_address(self, address: AddressRedaction) -> Self {
        Self { address, ..self }
    }

    /// Sets whether banners are included.
    #[must_use]
    pub const fn with_banner(self, include: bool) -> Self {
        Self {
            include_banner: include,
            ..self
        }
    }
}

impl Default for ExportOptions {
    fn default() -> Self {
        Self::new()
    }
}

/// Applies `redaction` to `addr`. Returns the (possibly masked) address and
/// the prefix length when redaction was applied.
#[must_use]
pub fn redact_addr(addr: IpAddr, redaction: AddressRedaction) -> (IpAddr, Option<u8>) {
    match redaction {
        AddressRedaction::None => (addr, None),
        AddressRedaction::Prefix { v4_bits, v6_bits } => match addr {
            IpAddr::V4(a) => {
                let bits = v4_bits.min(32);
                // `checked_shl(32)` is `None` for bits == 0 -> mask 0.
                let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                let masked = u32::from_be_bytes(a.octets()) & mask;
                (IpAddr::V4(Ipv4Addr::from(masked.to_be_bytes())), Some(bits))
            }
            IpAddr::V6(a) => {
                let bits = v6_bits.min(128);
                let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                let masked = u128::from_be_bytes(a.octets()) & mask;
                (IpAddr::V6(Ipv6Addr::from(masked.to_be_bytes())), Some(bits))
            }
        },
    }
}

/// Writes `bytes` as a JSON string literal (with quotes).
///
/// `"` and `\` are backslash-escaped, `\n` `\r` `\t` use short escapes,
/// bytes 0x20..=0x7E are written as-is and every other byte (controls,
/// DEL, 0x80..=0xFF) is written as `\u00XX`. Bytes are not decoded as UTF-8:
/// each byte maps to one code point, which keeps the output valid JSON and
/// byte-preserving for arbitrary (possibly hostile) input.
///
/// # Errors
///
/// Propagates errors from `out`.
pub fn write_json_string<W: Write>(out: &mut W, bytes: &[u8]) -> fmt::Result {
    out.write_char('"')?;
    for &b in bytes {
        match b {
            b'"' => out.write_str("\\\"")?,
            b'\\' => out.write_str("\\\\")?,
            b'\n' => out.write_str("\\n")?,
            b'\r' => out.write_str("\\r")?,
            b'\t' => out.write_str("\\t")?,
            0x20..=0x7E => out.write_char(char::from(b))?,
            _ => write!(out, "\\u{:04x}", b)?,
        }
    }
    out.write_char('"')
}

fn write_opt_bool<W: Write>(out: &mut W, v: Option<bool>) -> fmt::Result {
    out.write_str(match v {
        Some(true) => "true",
        Some(false) => "false",
        None => "null",
    })
}

fn write_opt_string<W: Write>(out: &mut W, v: Option<&[u8]>) -> fmt::Result {
    match v {
        Some(bytes) => write_json_string(out, bytes),
        None => out.write_str("null"),
    }
}

/// Writes one record as a single-line JSON object (no trailing newline).
///
/// Key order is fixed: `addr, transport, port, state, protocol, tls, product,
/// version, banner, banner_truncated, first_seen, last_seen, source,
/// authorization, changes`. Absent values are `null`; when banners are
/// excluded both `banner` and `banner_truncated` are `null`.
///
/// # Errors
///
/// Propagates errors from `out`.
pub fn write_record<W: Write>(out: &mut W, rec: &ServiceRecord, opts: &ExportOptions) -> fmt::Result {
    let key = rec.key();
    let (addr, prefix) = redact_addr(key.addr(), opts.address);
    out.write_str("{\"addr\":\"")?;
    write!(out, "{addr}")?;
    if let Some(bits) = prefix {
        write!(out, "/{bits}")?;
    }
    write!(
        out,
        "\",\"transport\":\"{}\",\"port\":{},\"state\":\"{}\",\"protocol\":",
        key.transport().as_str(),
        key.port(),
        rec.state().as_str()
    )?;
    write_opt_string(out, rec.protocol().map(|p| p.as_bytes()))?;
    out.write_str(",\"tls\":")?;
    write_opt_bool(out, rec.tls())?;
    out.write_str(",\"product\":")?;
    write_opt_string(out, rec.product().map(|t| t.as_bytes()))?;
    out.write_str(",\"version\":")?;
    write_opt_string(out, rec.version().map(|t| t.as_bytes()))?;
    out.write_str(",\"banner\":")?;
    match (opts.include_banner, rec.banner()) {
        (true, Some(b)) => {
            write_json_string(out, b.as_bytes())?;
            out.write_str(",\"banner_truncated\":")?;
            write_opt_bool(out, Some(b.is_truncated()))?;
        }
        _ => out.write_str("null,\"banner_truncated\":null")?,
    }
    write!(
        out,
        ",\"first_seen\":{},\"last_seen\":{},\"source\":{},\"authorization\":",
        rec.first_seen(),
        rec.last_seen(),
        rec.source().0
    )?;
    write_json_string(out, rec.authorization().as_str().as_bytes())?;
    write!(out, ",\"changes\":{}}}", rec.change_count())
}

/// Writes every record of `inv` in key order, one JSON object per line
/// (each line terminated by `\n`). Returns the number of lines written.
///
/// # Errors
///
/// Propagates errors from `out`; output written before the error remains in
/// the sink.
pub fn write_jsonl<W: Write, const N: usize>(
    out: &mut W,
    inv: &Inventory<N>,
    opts: &ExportOptions,
) -> Result<usize, fmt::Error> {
    let mut lines = 0usize;
    for rec in inv.iter() {
        write_record(out, rec, opts)?;
        out.write_char('\n')?;
        lines += 1;
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{Observation, PortState, ServiceKey, SourceId, Transport};
    use crate::text::{AuthorizationRef, ProtocolLabel};
    use std::string::String;

    fn ssh_record_inventory() -> Inventory<2> {
        let key = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), Transport::Tcp, 22).unwrap();
        let obs = Observation::new(
            key,
            PortState::Open,
            AuthorizationRef::new("ENG-2026-001").unwrap(),
            10,
            SourceId(1),
        )
        .with_protocol(ProtocolLabel::new("ssh").unwrap())
        .with_banner(b"SSH-2.0-Synthetic_1.0")
        .with_tls(false);
        let mut inv = Inventory::new();
        inv.observe(&obs).unwrap();
        inv
    }

    #[test]
    fn json_escaping() {
        let mut s = String::new();
        write_json_string(&mut s, b"a\"b\\c\nd\re\tf\x00g\x7fh\xffi").unwrap();
        assert_eq!(s, "\"a\\\"b\\\\c\\nd\\re\\tf\\u0000g\\u007fh\\u00ffi\"");
    }

    #[test]
    fn json_escaping_empty() {
        let mut s = String::new();
        write_json_string(&mut s, b"").unwrap();
        assert_eq!(s, "\"\"");
    }

    #[test]
    fn record_line_exact() {
        let inv = ssh_record_inventory();
        let mut s = String::new();
        let n = write_jsonl(&mut s, &inv, &ExportOptions::new()).unwrap();
        assert_eq!(n, 1);
        let expected = concat!(
            "{\"addr\":\"192.0.2.10\",\"transport\":\"tcp\",\"port\":22,\"state\":\"open\",",
            "\"protocol\":\"ssh\",\"tls\":false,\"product\":null,\"version\":null,",
            "\"banner\":\"SSH-2.0-Synthetic_1.0\",\"banner_truncated\":false,",
            "\"first_seen\":10,\"last_seen\":10,\"source\":1,",
            "\"authorization\":\"ENG-2026-001\",\"changes\":0}\n"
        );
        assert_eq!(s, expected);
    }

    #[test]
    fn redacted_preset_masks_address_and_banner() {
        let inv = ssh_record_inventory();
        let mut s = String::new();
        write_jsonl(&mut s, &inv, &ExportOptions::redacted()).unwrap();
        assert!(s.starts_with("{\"addr\":\"192.0.2.0/24\","));
        assert!(s.contains("\"banner\":null,\"banner_truncated\":null"));
        assert!(!s.contains("Synthetic"));
    }

    #[test]
    fn redaction_boundaries_v4() {
        let a = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 129));
        let p = |b| AddressRedaction::Prefix { v4_bits: b, v6_bits: 0 };
        assert_eq!(redact_addr(a, p(0)), (IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), Some(0)));
        assert_eq!(redact_addr(a, p(25)), (IpAddr::V4(Ipv4Addr::new(192, 0, 2, 128)), Some(25)));
        assert_eq!(redact_addr(a, p(32)), (a, Some(32)));
        assert_eq!(redact_addr(a, p(200)), (a, Some(32)));
        assert_eq!(redact_addr(a, AddressRedaction::None), (a, None));
    }

    #[test]
    fn redaction_boundaries_v6() {
        // 2001:db8:0:1::5 (RFC 3849 documentation prefix).
        let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 5));
        let p = |b| AddressRedaction::Prefix { v4_bits: 0, v6_bits: b };
        assert_eq!(
            redact_addr(a, p(32)),
            (IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0)), Some(32))
        );
        assert_eq!(
            redact_addr(a, p(64)),
            (IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0)), Some(64))
        );
        assert_eq!(redact_addr(a, p(128)), (a, Some(128)));
        assert_eq!(redact_addr(a, p(255)), (a, Some(128)));
        assert_eq!(redact_addr(a, p(0)), (IpAddr::V6(Ipv6Addr::UNSPECIFIED), Some(0)));

        let mut s = String::new();
        let (masked, bits) = redact_addr(a, p(64));
        write!(s, "{masked}/{}", bits.unwrap()).unwrap();
        // RFC 5952 text form produced by core's formatter.
        assert_eq!(s, "2001:db8:0:1::/64");
    }

    /// A sink that fails after `limit` bytes, to check error propagation.
    struct Limited {
        used: usize,
        limit: usize,
    }
    impl Write for Limited {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            self.used = self.used.checked_add(s.len()).ok_or(fmt::Error)?;
            if self.used > self.limit {
                Err(fmt::Error)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn sink_errors_propagate() {
        let inv = ssh_record_inventory();
        let mut sink = Limited { used: 0, limit: 8 };
        assert_eq!(write_jsonl(&mut sink, &inv, &ExportOptions::new()), Err(fmt::Error));
    }
}
