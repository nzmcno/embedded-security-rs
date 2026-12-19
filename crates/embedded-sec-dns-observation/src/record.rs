//! Questions, resource records and typed rdata views
//! (RFC 1035 §3.2, §3.3, §4.1.2, §4.1.3; RFC 3596; RFC 2782; RFC 6891).

use core::fmt;
use core::net::{Ipv4Addr, Ipv6Addr};

use crate::name::Name;
use crate::wire::{u16_at, u32_at, u8_at};
use crate::Error;

/// Resource record type (also used for QTYPE).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordType {
    /// 1: IPv4 host address.
    A,
    /// 2: authoritative name server.
    Ns,
    /// 5: canonical name.
    Cname,
    /// 6: start of authority.
    Soa,
    /// 12: domain name pointer.
    Ptr,
    /// 15: mail exchange.
    Mx,
    /// 16: text strings.
    Txt,
    /// 28: IPv6 host address (RFC 3596).
    Aaaa,
    /// 33: service locator (RFC 2782).
    Srv,
    /// 41: EDNS(0) OPT pseudo-record (RFC 6891).
    Opt,
    /// 255: QTYPE "any" (RFC 1035 §3.2.3).
    Any,
    /// Any other type, typed as opaque data.
    Unknown(u16),
}

impl RecordType {
    /// Maps a numeric type.
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            2 => Self::Ns,
            5 => Self::Cname,
            6 => Self::Soa,
            12 => Self::Ptr,
            15 => Self::Mx,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            41 => Self::Opt,
            255 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric code point.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ns => 2,
            Self::Cname => 5,
            Self::Soa => 6,
            Self::Ptr => 12,
            Self::Mx => 15,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Opt => 41,
            Self::Any => 255,
            Self::Unknown(v) => v,
        }
    }
}

/// Record class (also used for QCLASS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Class {
    /// 1: Internet.
    In,
    /// 3: Chaos.
    Ch,
    /// 4: Hesiod.
    Hs,
    /// 254: QCLASS NONE (RFC 2136).
    None,
    /// 255: QCLASS ANY.
    Any,
    /// Any other value.
    Unknown(u16),
}

impl Class {
    /// Maps a numeric class.
    #[must_use]
    pub const fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::In,
            3 => Self::Ch,
            4 => Self::Hs,
            254 => Self::None,
            255 => Self::Any,
            other => Self::Unknown(other),
        }
    }

    /// Returns the numeric code point.
    #[must_use]
    pub const fn to_u16(self) -> u16 {
        match self {
            Self::In => 1,
            Self::Ch => 3,
            Self::Hs => 4,
            Self::None => 254,
            Self::Any => 255,
            Self::Unknown(v) => v,
        }
    }
}

/// An entry of the question section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Question<'a> {
    /// Queried name.
    pub name: Name<'a>,
    /// Queried type.
    pub qtype: RecordType,
    /// Queried class.
    pub qclass: Class,
}

/// A resource record of the answer, authority or additional section.
///
/// The rdata is validated lazily by [`Record::data`]. `Debug` prints the
/// header fields and the rdata length, not the rdata or the whole message.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// Owner name.
    pub name: Name<'a>,
    /// Record type.
    pub rtype: RecordType,
    /// Raw CLASS field. For OPT this is the requestor's UDP payload size.
    pub class_raw: u16,
    /// Raw TTL field. For OPT this carries extended RCODE, version and flags.
    pub ttl: u32,
    msg: &'a [u8],
    rdata_offset: usize,
    rdata_end: usize,
    max_jumps: u8,
}

impl fmt::Debug for Record<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("name", &self.name)
            .field("rtype", &self.rtype)
            .field("class_raw", &self.class_raw)
            .field("ttl", &self.ttl)
            .field("rdata_offset", &self.rdata_offset)
            .field("rdata_len", &self.rdata_end.saturating_sub(self.rdata_offset))
            .finish()
    }
}

impl<'a> Record<'a> {
    /// Builds a record view. `rdata_offset..rdata_end` must lie inside `msg`
    /// (checked by the caller; out-of-range values only yield empty rdata).
    #[allow(clippy::too_many_arguments)]
    pub(crate) const fn new(
        name: Name<'a>,
        rtype: RecordType,
        class_raw: u16,
        ttl: u32,
        msg: &'a [u8],
        rdata_offset: usize,
        rdata_end: usize,
        max_jumps: u8,
    ) -> Self {
        Self {
            name,
            rtype,
            class_raw,
            ttl,
            msg,
            rdata_offset,
            rdata_end,
            max_jumps,
        }
    }

    /// Typed class (meaningless for OPT records).
    #[must_use]
    pub const fn class(&self) -> Class {
        Class::from_u16(self.class_raw)
    }

    /// Raw rdata octets.
    #[must_use]
    pub fn rdata(&self) -> &'a [u8] {
        self.msg.get(self.rdata_offset..self.rdata_end).unwrap_or(&[])
    }

    /// Offset of the rdata in the message.
    #[must_use]
    pub const fn rdata_offset(&self) -> usize {
        self.rdata_offset
    }

    /// Decodes and validates the rdata according to the record type.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRdLength`] when the rdata length does not match the
    /// type, or an embedded name runs past the rdata; name errors
    /// ([`Error::PointerLoop`], [`Error::ForwardPointer`], ...) for invalid
    /// embedded names.
    pub fn data(&self) -> Result<RData<'a>, Error> {
        let rd = self.rdata();
        match self.rtype {
            RecordType::A => {
                let arr: [u8; 4] = rd.try_into().map_err(|_| Error::InvalidRdLength)?;
                Ok(RData::A(Ipv4Addr::from(arr)))
            }
            RecordType::Aaaa => {
                let arr: [u8; 16] = rd.try_into().map_err(|_| Error::InvalidRdLength)?;
                Ok(RData::Aaaa(Ipv6Addr::from(arr)))
            }
            RecordType::Ns => self.exact_name(0).map(RData::Ns),
            RecordType::Cname => self.exact_name(0).map(RData::Cname),
            RecordType::Ptr => self.exact_name(0).map(RData::Ptr),
            RecordType::Mx => {
                let preference = u16_at(rd, 0).ok_or(Error::InvalidRdLength)?;
                let exchange = self.exact_name(2)?;
                Ok(RData::Mx {
                    preference,
                    exchange,
                })
            }
            RecordType::Srv => {
                let priority = u16_at(rd, 0).ok_or(Error::InvalidRdLength)?;
                let weight = u16_at(rd, 2).ok_or(Error::InvalidRdLength)?;
                let port = u16_at(rd, 4).ok_or(Error::InvalidRdLength)?;
                let target = self.exact_name(6)?;
                Ok(RData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                })
            }
            RecordType::Soa => self.soa().map(RData::Soa),
            RecordType::Txt => TxtStrings::new(rd).map(RData::Txt),
            RecordType::Opt => EdnsOptions::new(rd).map(RData::Opt),
            RecordType::Any | RecordType::Unknown(_) => Ok(RData::Unknown {
                rtype: self.rtype.to_u16(),
                data: rd,
            }),
        }
    }

    /// For an OPT record, decodes the EDNS(0) fields (RFC 6891 §6.1.2,
    /// §6.1.3). Returns `Ok(None)` for other record types.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRdLength`] when the option list is malformed.
    pub fn edns(&self) -> Result<Option<Edns<'a>>, Error> {
        if self.rtype != RecordType::Opt {
            return Ok(None);
        }
        let options = EdnsOptions::new(self.rdata())?;
        let [ext, version, flags_hi, flags_lo] = self.ttl.to_be_bytes();
        let flags = u16::from_be_bytes([flags_hi, flags_lo]);
        Ok(Some(Edns {
            udp_payload_size: self.class_raw,
            extended_rcode_high: ext,
            version,
            dnssec_ok: flags & 0x8000 != 0,
            z: flags & 0x7FFF,
            options,
        }))
    }

    /// Parses a name that starts `rel` octets into the rdata and must end
    /// exactly at the rdata end.
    fn exact_name(&self, rel: usize) -> Result<Name<'a>, Error> {
        let (name, end) = self.name_in_rdata(rel)?;
        if end != self.rdata_end {
            return Err(Error::InvalidRdLength);
        }
        Ok(name)
    }

    /// Parses a name inside the rdata. The message view is cut at the rdata
    /// end, so in-place labels cannot run past it; pointers may still target
    /// earlier parts of the message.
    fn name_in_rdata(&self, rel: usize) -> Result<(Name<'a>, usize), Error> {
        let start = self.rdata_offset.checked_add(rel).ok_or(Error::InvalidRdLength)?;
        if start >= self.rdata_end {
            return Err(Error::InvalidRdLength);
        }
        let view = self.msg.get(..self.rdata_end).ok_or(Error::InvalidRdLength)?;
        Name::parse_at(view, start, self.max_jumps).map_err(|e| match e {
            Error::Truncated => Error::InvalidRdLength,
            other => other,
        })
    }

    fn soa(&self) -> Result<Soa<'a>, Error> {
        let (mname, after_m) = self.name_in_rdata(0)?;
        let rel = after_m
            .checked_sub(self.rdata_offset)
            .ok_or(Error::InvalidRdLength)?;
        let (rname, after_r) = self.name_in_rdata(rel)?;
        // Five 32-bit fields follow and must exactly fill the rdata.
        if after_r.checked_add(20) != Some(self.rdata_end) {
            return Err(Error::InvalidRdLength);
        }
        let field = |i: usize| {
            u32_at(self.msg, after_r.saturating_add(i.saturating_mul(4))).ok_or(Error::InvalidRdLength)
        };
        Ok(Soa {
            mname,
            rname,
            serial: field(0)?,
            refresh: field(1)?,
            retry: field(2)?,
            expire: field(3)?,
            minimum: field(4)?,
        })
    }
}

/// Typed rdata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RData<'a> {
    /// IPv4 address (4 octets).
    A(Ipv4Addr),
    /// IPv6 address (16 octets, RFC 3596 §2.2).
    Aaaa(Ipv6Addr),
    /// Name server.
    Ns(Name<'a>),
    /// Canonical name target.
    Cname(Name<'a>),
    /// Pointer target.
    Ptr(Name<'a>),
    /// Mail exchange.
    Mx {
        /// Preference (lower is preferred).
        preference: u16,
        /// Exchange host.
        exchange: Name<'a>,
    },
    /// One or more character-strings.
    Txt(TxtStrings<'a>),
    /// Start of authority.
    Soa(Soa<'a>),
    /// Service locator (RFC 2782). RFC 2782 forbids compressing the target;
    /// compressed targets are accepted (see `Name::pointer_jumps`).
    Srv {
        /// Priority.
        priority: u16,
        /// Weight.
        weight: u16,
        /// Port.
        port: u16,
        /// Target host.
        target: Name<'a>,
    },
    /// EDNS(0) options of an OPT record.
    Opt(EdnsOptions<'a>),
    /// Any other type, as opaque octets.
    Unknown {
        /// Numeric type.
        rtype: u16,
        /// Raw rdata.
        data: &'a [u8],
    },
}

/// SOA rdata (RFC 1035 §3.3.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Soa<'a> {
    /// Primary name server.
    pub mname: Name<'a>,
    /// Responsible mailbox.
    pub rname: Name<'a>,
    /// Zone serial.
    pub serial: u32,
    /// Refresh interval (seconds).
    pub refresh: u32,
    /// Retry interval (seconds).
    pub retry: u32,
    /// Expire limit (seconds).
    pub expire: u32,
    /// Minimum / negative-caching TTL (seconds).
    pub minimum: u32,
}

/// Validated TXT rdata: an iterator over its character-strings.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TxtStrings<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> TxtStrings<'a> {
    /// Validates that `data` is one or more `<character-string>`s that exactly
    /// fill it (RFC 1035 §3.3.14).
    fn new(data: &'a [u8]) -> Result<Self, Error> {
        if data.is_empty() {
            return Err(Error::InvalidRdLength);
        }
        let mut pos = 0usize;
        while pos < data.len() {
            let len = u8_at(data, pos).ok_or(Error::InvalidRdLength)?;
            pos = pos
                .checked_add(1)
                .and_then(|p| p.checked_add(usize::from(len)))
                .ok_or(Error::InvalidRdLength)?;
        }
        if pos != data.len() {
            return Err(Error::InvalidRdLength);
        }
        Ok(Self { data, pos: 0 })
    }

    /// Total rdata length.
    #[must_use]
    pub const fn rdata_len(&self) -> usize {
        self.data.len()
    }
}

impl<'a> Iterator for TxtStrings<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        let len = usize::from(u8_at(self.data, self.pos)?);
        let start = self.pos.checked_add(1)?;
        let end = start.checked_add(len)?;
        let s = self.data.get(start..end)?;
        self.pos = end;
        Some(s)
    }
}

impl fmt::Debug for TxtStrings<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // TXT records can carry tokens or verification secrets: do not print
        // their content.
        f.debug_struct("TxtStrings")
            .field("rdata_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

/// One EDNS(0) option.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EdnsOption<'a> {
    /// Option code.
    pub code: u16,
    /// Option data.
    pub data: &'a [u8],
}

impl fmt::Debug for EdnsOption<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Options such as cookies (code 10) are identifiers; print length only.
        f.debug_struct("EdnsOption")
            .field("code", &self.code)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Validated EDNS(0) option list: an iterator over [`EdnsOption`]s
/// (RFC 6891 §6.1.2).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EdnsOptions<'a> {
    data: &'a [u8],
    pos: usize,
}

impl fmt::Debug for EdnsOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdnsOptions")
            .field("rdata_len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl<'a> EdnsOptions<'a> {
    fn new(data: &'a [u8]) -> Result<Self, Error> {
        let mut pos = 0usize;
        while pos < data.len() {
            let len = u16_at(data, pos.saturating_add(2)).ok_or(Error::InvalidRdLength)?;
            pos = pos
                .checked_add(4)
                .and_then(|p| p.checked_add(usize::from(len)))
                .ok_or(Error::InvalidRdLength)?;
        }
        if pos != data.len() {
            return Err(Error::InvalidRdLength);
        }
        Ok(Self { data, pos: 0 })
    }
}

impl<'a> Iterator for EdnsOptions<'a> {
    type Item = EdnsOption<'a>;

    fn next(&mut self) -> Option<EdnsOption<'a>> {
        let code = u16_at(self.data, self.pos)?;
        let len = u16_at(self.data, self.pos.checked_add(2)?)?;
        let start = self.pos.checked_add(4)?;
        let end = start.checked_add(usize::from(len))?;
        let data = self.data.get(start..end)?;
        self.pos = end;
        Some(EdnsOption { code, data })
    }
}

/// Decoded EDNS(0) pseudo-header of an OPT record (RFC 6891 §6.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns<'a> {
    /// Requestor's UDP payload size (CLASS field).
    pub udp_payload_size: u16,
    /// Upper 8 bits of the 12-bit extended RCODE.
    pub extended_rcode_high: u8,
    /// EDNS version (0 is the only version defined by RFC 6891).
    pub version: u8,
    /// DO bit (RFC 3225).
    pub dnssec_ok: bool,
    /// Remaining 15 flag bits; must be zero.
    pub z: u16,
    /// Options.
    pub options: EdnsOptions<'a>,
}

impl Edns<'_> {
    /// Combines the extended RCODE bits with the 4-bit header RCODE.
    #[must_use]
    pub const fn extended_rcode(&self, header_rcode: u8) -> u16 {
        ((self.extended_rcode_high as u16) << 4) | (header_rcode & 0x0F) as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(msg: &[u8], name_off: usize, rtype: RecordType, rdata_offset: usize) -> Record<'_> {
        let (name, _) = Name::parse_at(msg, name_off, 8).unwrap();
        Record::new(name, rtype, 1, 300, msg, rdata_offset, msg.len(), 8)
    }

    #[test]
    fn code_points_round_trip() {
        for v in [0u16, 1, 2, 5, 6, 12, 15, 16, 28, 33, 41, 255, 65, 65535] {
            assert_eq!(RecordType::from_u16(v).to_u16(), v);
            assert_eq!(Class::from_u16(v).to_u16(), v);
        }
        assert_eq!(RecordType::from_u16(99), RecordType::Unknown(99));
        assert_eq!(Class::from_u16(2), Class::Unknown(2));
    }

    #[test]
    fn a_and_aaaa_lengths() {
        // root name at 0, rdata 192.0.2.1 at 1..5
        let msg = [0u8, 192, 0, 2, 1];
        assert_eq!(
            record(&msg, 0, RecordType::A, 1).data(),
            Ok(RData::A(Ipv4Addr::new(192, 0, 2, 1)))
        );
        // 3-octet A rdata
        assert_eq!(record(&msg, 0, RecordType::A, 2).data(), Err(Error::InvalidRdLength));
        // AAAA must be 16 octets
        assert_eq!(record(&msg, 0, RecordType::Aaaa, 1).data(), Err(Error::InvalidRdLength));
        let mut msg6 = [0u8; 17];
        msg6[1] = 0x20;
        msg6[2] = 0x01;
        msg6[3] = 0x0d;
        msg6[4] = 0xb8;
        msg6[16] = 1;
        assert_eq!(
            record(&msg6, 0, RecordType::Aaaa, 1).data(),
            Ok(RData::Aaaa(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
        );
    }

    #[test]
    fn cname_must_fill_rdata() {
        // 0: root owner; 1..: rdata = 7 'example' 0 ; one extra octet appended
        let mut msg = std::vec![0u8];
        msg.extend_from_slice(b"\x07example\x00");
        let ok = record(&msg, 0, RecordType::Cname, 1).data().unwrap();
        match ok {
            RData::Cname(n) => assert_eq!(std::format!("{n}"), "example"),
            other => panic!("unexpected {other:?}"),
        }
        msg.push(0xAA);
        assert_eq!(record(&msg, 0, RecordType::Cname, 1).data(), Err(Error::InvalidRdLength));
    }

    #[test]
    fn name_cannot_run_past_rdata() {
        // rdata = 7 'exa' (label claims 7 octets, only 3 present)
        let mut msg = std::vec![0u8];
        msg.extend_from_slice(b"\x07exa");
        assert_eq!(record(&msg, 0, RecordType::Ptr, 1).data(), Err(Error::InvalidRdLength));
    }

    #[test]
    fn mx_and_srv() {
        // MX: preference 10, exchange = root
        let msg = [0u8, 0, 10, 0];
        assert!(matches!(
            record(&msg, 0, RecordType::Mx, 1).data(),
            Ok(RData::Mx { preference: 10, .. })
        ));
        // MX with only one octet
        let short = [0u8, 0];
        assert_eq!(record(&short, 0, RecordType::Mx, 1).data(), Err(Error::InvalidRdLength));
        // SRV: priority 1, weight 2, port 5060, target root
        let srv = [0u8, 0, 1, 0, 2, 0x13, 0xC4, 0];
        assert!(matches!(
            record(&srv, 0, RecordType::Srv, 1).data(),
            Ok(RData::Srv { priority: 1, weight: 2, port: 5060, .. })
        ));
    }

    #[test]
    fn soa_fields() {
        // owner root; rdata: mname root, rname root, then 5 u32 fields 1..=5
        let mut msg = std::vec![0u8, 0, 0];
        for v in 1u32..=5 {
            msg.extend_from_slice(&v.to_be_bytes());
        }
        match record(&msg, 0, RecordType::Soa, 1).data().unwrap() {
            RData::Soa(s) => {
                assert_eq!((s.serial, s.refresh, s.retry, s.expire, s.minimum), (1, 2, 3, 4, 5));
                assert!(s.mname.is_root() && s.rname.is_root());
            }
            other => panic!("unexpected {other:?}"),
        }
        msg.pop();
        assert_eq!(record(&msg, 0, RecordType::Soa, 1).data(), Err(Error::InvalidRdLength));
    }

    #[test]
    fn txt_strings() {
        // two strings: "ab" and ""
        let msg = [0u8, 2, b'a', b'b', 0];
        match record(&msg, 0, RecordType::Txt, 1).data().unwrap() {
            RData::Txt(t) => {
                let mut it = t;
                assert_eq!(it.next(), Some(&b"ab"[..]));
                assert_eq!(it.next(), Some(&b""[..]));
                assert_eq!(it.next(), None);
            }
            other => panic!("unexpected {other:?}"),
        }
        // string length exceeds rdata
        let bad = [0u8, 5, b'a'];
        assert_eq!(record(&bad, 0, RecordType::Txt, 1).data(), Err(Error::InvalidRdLength));
        // empty TXT rdata
        let empty = [0u8];
        assert_eq!(record(&empty, 0, RecordType::Txt, 1).data(), Err(Error::InvalidRdLength));
    }

    #[test]
    fn opt_options_and_edns_fields() {
        // owner root; rdata: option code 10 len 2 [1,2]
        let msg = [0u8, 0, 10, 0, 2, 1, 2];
        let (name, _) = Name::parse_at(&msg, 0, 0).unwrap();
        // ttl: ext rcode 1, version 0, DO set
        let rec = Record::new(name, RecordType::Opt, 1232, 0x0100_8000, &msg, 1, msg.len(), 0);
        let edns = rec.edns().unwrap().unwrap();
        assert_eq!(edns.udp_payload_size, 1232);
        assert_eq!(edns.extended_rcode_high, 1);
        assert_eq!(edns.version, 0);
        assert!(edns.dnssec_ok);
        assert_eq!(edns.z, 0);
        // extended rcode 1<<4 | 0 = 16 (BADVERS, RFC 6891 §9)
        assert_eq!(edns.extended_rcode(0), 16);
        let opts: std::vec::Vec<_> = edns.options.collect();
        assert_eq!(opts.len(), 1);
        assert_eq!(opts[0].code, 10);
        assert_eq!(opts[0].data, &[1, 2]);
        // truncated option header
        let bad = [0u8, 0, 10, 0];
        let rec = Record::new(name, RecordType::Opt, 512, 0, &bad, 1, bad.len(), 0);
        assert_eq!(rec.edns(), Err(Error::InvalidRdLength));
        assert_eq!(rec.data(), Err(Error::InvalidRdLength));
    }

    #[test]
    fn unknown_type_is_opaque() {
        let msg = [0u8, 9, 9];
        assert_eq!(
            record(&msg, 0, RecordType::Unknown(99), 1).data(),
            Ok(RData::Unknown { rtype: 99, data: &[9, 9] })
        );
    }

    #[test]
    fn txt_debug_redacts_content() {
        let msg = [0u8, 6, b's', b'e', b'c', b'r', b'e', b't'];
        let d = record(&msg, 0, RecordType::Txt, 1).data().unwrap();
        let s = std::format!("{d:?}");
        assert!(!s.contains("secret"));
    }
}
