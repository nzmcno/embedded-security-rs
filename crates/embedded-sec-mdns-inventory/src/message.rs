//! Bounded mDNS message reader (RFC 1035 §4.1 wire format with the mDNS
//! interpretation of the class top bit, RFC 6762 §5.4 and §10.2).

use crate::error::Error;
use crate::name::{read_name, Name};
use crate::txt::Txt;

/// Length of the fixed DNS header.
pub const HEADER_LEN: usize = 12;
/// mDNS packet size limit (RFC 6762 §17). The RFC limit of 9000 octets
/// includes the IP and UDP headers, so comparing only the DNS payload with
/// it is lenient by 28 (IPv4) or 48 (IPv6) octets. Larger messages are still
/// parsed but produce an [`crate::FindingKind::OversizedMessage`].
pub const MDNS_MAX_MESSAGE_LEN: usize = 9000;

/// Reads `N` bytes at `pos` without panicking.
fn take<const N: usize>(msg: &[u8], pos: usize) -> Result<[u8; N], Error> {
    msg.get(pos..)
        .and_then(|s| s.first_chunk::<N>())
        .copied()
        .ok_or(Error::Truncated)
}

/// The fixed 12-octet DNS header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Header {
    /// Message ID (zero in multicast mDNS, RFC 6762 §18.1).
    pub id: u16,
    /// Raw flags word.
    pub flags: u16,
    /// Question count.
    pub qdcount: u16,
    /// Answer count.
    pub ancount: u16,
    /// Authority count.
    pub nscount: u16,
    /// Additional count.
    pub arcount: u16,
}

impl Header {
    /// QR bit: `true` for responses.
    pub fn is_response(&self) -> bool {
        self.flags & 0x8000 != 0
    }

    /// OPCODE (must be 0 in mDNS, RFC 6762 §18.3).
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0F) as u8
    }

    /// AA bit.
    pub fn authoritative(&self) -> bool {
        self.flags & 0x0400 != 0
    }

    /// TC bit (in mDNS queries: more known answers follow, RFC 6762 §18.5).
    pub fn truncated(&self) -> bool {
        self.flags & 0x0200 != 0
    }

    /// RCODE (must be 0 in mDNS, RFC 6762 §18.11).
    pub fn rcode(&self) -> u8 {
        (self.flags & 0x000F) as u8
    }
}

/// Resource record types this crate interprets. Others are kept as
/// [`RecordType::Other`] with their raw value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RecordType {
    /// IPv4 address (1).
    A,
    /// Domain name pointer (12).
    Ptr,
    /// Text strings (16).
    Txt,
    /// IPv6 address (28).
    Aaaa,
    /// Service location (33, RFC 2782).
    Srv,
    /// NSEC (47), used by mDNS for negative responses (RFC 6762 §6.1).
    Nsec,
    /// ANY / `*` (255), questions only.
    Any,
    /// Any other type code.
    Other(u16),
}

impl RecordType {
    /// Maps a wire type code.
    pub fn from_u16(v: u16) -> Self {
        match v {
            1 => Self::A,
            12 => Self::Ptr,
            16 => Self::Txt,
            28 => Self::Aaaa,
            33 => Self::Srv,
            47 => Self::Nsec,
            255 => Self::Any,
            other => Self::Other(other),
        }
    }

    /// The wire type code.
    pub fn to_u16(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Ptr => 12,
            Self::Txt => 16,
            Self::Aaaa => 28,
            Self::Srv => 33,
            Self::Nsec => 47,
            Self::Any => 255,
            Self::Other(v) => v,
        }
    }
}

/// Message section a record was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Section {
    /// Answer section.
    Answer,
    /// Authority section (used for probe tie-breaking, RFC 6762 §8.2).
    Authority,
    /// Additional section.
    Additional,
}

/// One question.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Question<'a> {
    /// Zero-based question index.
    pub index: u16,
    /// QNAME.
    pub name: Name<'a>,
    /// QTYPE.
    pub qtype: RecordType,
    /// QCLASS with the top bit removed.
    pub class: u16,
    /// Top bit of QCLASS: the "unicast response" (QU) bit (RFC 6762 §5.4).
    pub unicast_response: bool,
}

/// SRV RDATA (RFC 2782). Name compression in the target is accepted, as
/// RFC 6762 §18.14 permits for mDNS.
#[derive(Debug, Clone, Copy)]
pub struct Srv<'a> {
    /// Priority.
    pub priority: u16,
    /// Weight.
    pub weight: u16,
    /// Port.
    pub port: u16,
    /// Target host name.
    pub target: Name<'a>,
}

/// Interpreted RDATA. `Debug` prints addresses, redacted names and the
/// length (not the bytes) of TXT and unknown RDATA.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum RData<'a> {
    /// IPv4 address.
    A([u8; 4]),
    /// IPv6 address.
    Aaaa([u8; 16]),
    /// PTR target.
    Ptr(Name<'a>),
    /// SRV data.
    Srv(Srv<'a>),
    /// TXT data (structure checked lazily, see [`Txt::is_well_formed`]).
    Txt(Txt<'a>),
    /// Any other type: raw RDATA.
    Other(&'a [u8]),
}

impl core::fmt::Debug for RData<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::A(a) => f.debug_tuple("A").field(a).finish(),
            Self::Aaaa(a) => f.debug_tuple("Aaaa").field(a).finish(),
            Self::Ptr(n) => f.debug_tuple("Ptr").field(n).finish(),
            Self::Srv(s) => f.debug_tuple("Srv").field(s).finish(),
            Self::Txt(t) => f.debug_tuple("Txt").field(t).finish(),
            Self::Other(b) => write!(f, "Other(<{} octets>)", b.len()),
        }
    }
}

/// One resource record.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Record<'a> {
    /// Zero-based index across answer, authority and additional sections.
    pub index: u32,
    /// Section the record came from.
    pub section: Section,
    /// Owner name.
    pub name: Name<'a>,
    /// Record type.
    pub rtype: RecordType,
    /// CLASS with the top bit removed.
    pub class: u16,
    /// Top bit of CLASS: the "cache-flush" bit (RFC 6762 §10.2).
    pub cache_flush: bool,
    /// TTL in seconds. Zero is a "goodbye" (RFC 6762 §10.1).
    pub ttl: u32,
    /// RDLENGTH.
    pub rdata_len: u16,
    /// Interpreted RDATA.
    pub data: RData<'a>,
}

fn read_question(msg: &[u8], pos: usize, index: u16) -> Result<(Question<'_>, usize), Error> {
    let (name, p) = read_name(msg, pos)?;
    let [t0, t1, c0, c1] = take::<4>(msg, p)?;
    let class_raw = u16::from_be_bytes([c0, c1]);
    let q = Question {
        index,
        name,
        qtype: RecordType::from_u16(u16::from_be_bytes([t0, t1])),
        class: class_raw & 0x7FFF,
        unicast_response: class_raw & 0x8000 != 0,
    };
    // `take` succeeded, so p + 4 <= msg.len().
    Ok((q, p + 4))
}

fn read_record(
    msg: &[u8],
    pos: usize,
    section: Section,
    index: u32,
) -> Result<(Record<'_>, usize), Error> {
    let (name, p) = read_name(msg, pos)?;
    let [t0, t1, c0, c1, l0, l1, l2, l3, r0, r1] = take::<10>(msg, p)?;
    let rtype_raw = u16::from_be_bytes([t0, t1]);
    let class_raw = u16::from_be_bytes([c0, c1]);
    let ttl = u32::from_be_bytes([l0, l1, l2, l3]);
    let rdata_len = u16::from_be_bytes([r0, r1]);
    // `take` succeeded, so p + 10 <= msg.len().
    let rstart = p + 10;
    let rend = rstart
        .checked_add(usize::from(rdata_len))
        .ok_or(Error::Truncated)?;
    let rdata = msg.get(rstart..rend).ok_or(Error::Truncated)?;
    let rtype = RecordType::from_u16(rtype_raw);
    let bad_len = Error::BadRdataLength {
        rtype: rtype_raw,
        len: rdata_len,
    };
    let data = match rtype {
        RecordType::A => RData::A(rdata.try_into().map_err(|_| bad_len)?),
        RecordType::Aaaa => RData::Aaaa(rdata.try_into().map_err(|_| bad_len)?),
        RecordType::Ptr => {
            let (target, end) = read_name(msg, rstart)?;
            if end != rend {
                return Err(Error::RdataNameOverrun);
            }
            RData::Ptr(target)
        }
        RecordType::Srv => {
            if rdata.len() < 7 {
                return Err(bad_len);
            }
            let [p0, p1, w0, w1, o0, o1] = take::<6>(msg, rstart)?;
            let (target, end) = read_name(msg, rstart + 6)?;
            if end != rend {
                return Err(Error::RdataNameOverrun);
            }
            RData::Srv(Srv {
                priority: u16::from_be_bytes([p0, p1]),
                weight: u16::from_be_bytes([w0, w1]),
                port: u16::from_be_bytes([o0, o1]),
                target,
            })
        }
        RecordType::Txt => RData::Txt(Txt::new(rdata)),
        _ => RData::Other(rdata),
    };
    let record = Record {
        index,
        section,
        name,
        rtype,
        class: class_raw & 0x7FFF,
        cache_flush: class_raw & 0x8000 != 0,
        ttl,
        rdata_len,
        data,
    };
    Ok((record, rend))
}

/// A fully validated mDNS message.
///
/// [`Message::parse`] walks every section once; afterwards the
/// [`Message::questions`] and [`Message::records`] iterators cannot fail.
/// `Debug` shows the header and lengths only, never payload bytes.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    bytes: &'a [u8],
    header: Header,
    records_start: usize,
    end: usize,
}

impl<'a> Message<'a> {
    /// Parses and validates a complete message.
    ///
    /// Work is linear in `bytes.len()`: every question consumes at least 5
    /// octets and every record at least 11, so the header counts cannot
    /// cause work beyond the input length.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, Error> {
        let [i0, i1, f0, f1, q0, q1, a0, a1, n0, n1, r0, r1] = take::<HEADER_LEN>(bytes, 0)?;
        let header = Header {
            id: u16::from_be_bytes([i0, i1]),
            flags: u16::from_be_bytes([f0, f1]),
            qdcount: u16::from_be_bytes([q0, q1]),
            ancount: u16::from_be_bytes([a0, a1]),
            nscount: u16::from_be_bytes([n0, n1]),
            arcount: u16::from_be_bytes([r0, r1]),
        };
        let mut pos = HEADER_LEN;
        for i in 0..header.qdcount {
            let (_, next) = read_question(bytes, pos, i)?;
            pos = next;
        }
        let records_start = pos;
        let total = u32::from(header.ancount) + u32::from(header.nscount) + u32::from(header.arcount);
        for i in 0..total {
            let (_, next) = read_record(bytes, pos, Section::Answer, i)?;
            pos = next;
        }
        Ok(Self {
            bytes,
            header,
            records_start,
            end: pos,
        })
    }

    /// The header.
    pub fn header(&self) -> Header {
        self.header
    }

    /// Total length of the supplied bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// `true` if the supplied bytes were empty (never, after a successful parse).
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Octets after the last record (ignored, but reported for analysis).
    pub fn trailing_len(&self) -> usize {
        self.bytes.len().saturating_sub(self.end)
    }

    /// Iterates over the questions.
    pub fn questions(&self) -> Questions<'a> {
        Questions {
            msg: self.bytes,
            pos: HEADER_LEN,
            next_index: 0,
            remaining: self.header.qdcount,
        }
    }

    /// Iterates over answer, authority and additional records in order.
    pub fn records(&self) -> Records<'a> {
        Records {
            msg: self.bytes,
            pos: self.records_start,
            remaining: [self.header.ancount, self.header.nscount, self.header.arcount],
            section: 0,
            next_index: 0,
        }
    }
}

impl core::fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Message")
            .field("header", &self.header)
            .field("len", &self.bytes.len())
            .field("trailing_len", &self.trailing_len())
            .finish()
    }
}

/// Iterator over questions of a validated message.
#[derive(Clone)]
pub struct Questions<'a> {
    msg: &'a [u8],
    pos: usize,
    next_index: u16,
    remaining: u16,
}

impl<'a> Iterator for Questions<'a> {
    type Item = Question<'a>;

    fn next(&mut self) -> Option<Question<'a>> {
        if self.remaining == 0 {
            return None;
        }
        match read_question(self.msg, self.pos, self.next_index) {
            Ok((q, next)) => {
                self.pos = next;
                self.remaining -= 1;
                self.next_index = self.next_index.wrapping_add(1);
                Some(q)
            }
            // Unreachable after `Message::parse`; stop defensively.
            Err(_) => {
                self.remaining = 0;
                None
            }
        }
    }
}

/// Iterator over records of a validated message.
#[derive(Clone)]
pub struct Records<'a> {
    msg: &'a [u8],
    pos: usize,
    remaining: [u16; 3],
    section: usize,
    next_index: u32,
}

impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;

    fn next(&mut self) -> Option<Record<'a>> {
        // Bounded: `section` only increases and stops at 3.
        loop {
            let section = match self.section {
                0 => Section::Answer,
                1 => Section::Authority,
                2 => Section::Additional,
                _ => return None,
            };
            let remaining = self.remaining.get_mut(self.section)?;
            if *remaining == 0 {
                self.section += 1;
                continue;
            }
            *remaining -= 1;
            return match read_record(self.msg, self.pos, section, self.next_index) {
                Ok((rec, next)) => {
                    self.pos = next;
                    self.next_index = self.next_index.saturating_add(1);
                    Some(rec)
                }
                // Unreachable after `Message::parse`; stop defensively.
                Err(_) => {
                    self.section = 3;
                    None
                }
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Hand-encoded mDNS response with one PTR answer using compression.
    ///
    /// ```text
    /// off  bytes                         meaning
    /// 0    00 00                         ID 0
    /// 2    84 00                         QR=1, AA=1, opcode 0, rcode 0
    /// 4    00 00 00 01 00 00 00 00       QD=0 AN=1 NS=0 AR=0
    /// 12   04 '_ipp'                     label "_ipp"
    /// 17   04 '_tcp'                     label "_tcp"
    /// 22   05 'local'                    label "local"
    /// 28   00                            root
    /// 29   00 0C                         TYPE PTR
    /// 31   00 01                         CLASS IN, cache-flush 0
    /// 33   00 00 11 94                   TTL 4500
    /// 37   00 0A                         RDLENGTH 10
    /// 39   07 'Printer'                  label "Printer"
    /// 47   C0 0C                         pointer to offset 12
    /// 49   (end)
    /// ```
    const PTR_RESPONSE: &[u8] = &[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, //
        0x04, b'_', b'i', b'p', b'p', //
        0x04, b'_', b't', b'c', b'p', //
        0x05, b'l', b'o', b'c', b'a', b'l', 0x00, //
        0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x11, 0x94, 0x00, 0x0A, //
        0x07, b'P', b'r', b'i', b'n', b't', b'e', b'r', 0xC0, 0x0C,
    ];

    #[test]
    fn parses_hand_encoded_ptr() {
        assert_eq!(PTR_RESPONSE.len(), 49);
        let m = Message::parse(PTR_RESPONSE).unwrap();
        let h = m.header();
        assert!(h.is_response());
        assert!(h.authoritative());
        assert_eq!(h.opcode(), 0);
        assert_eq!(h.rcode(), 0);
        assert_eq!(m.trailing_len(), 0);
        let recs: Vec<Record<'_>> = m.records().collect();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.rtype, RecordType::Ptr);
        assert_eq!(r.ttl, 4500);
        assert_eq!(r.class, 1);
        assert!(!r.cache_flush);
        assert!(r.name.eq_dotted(b"_ipp._tcp.local"));
        match r.data {
            RData::Ptr(t) => assert!(t.eq_dotted(b"Printer._ipp._tcp.local")),
            other => panic!("unexpected rdata {other:?}"),
        }
    }

    #[test]
    fn every_truncation_of_valid_message_is_an_error() {
        for cut in 0..PTR_RESPONSE.len() {
            let r = Message::parse(&PTR_RESPONSE[..cut]);
            assert!(r.is_err(), "prefix of {cut} octets must not parse");
        }
    }

    #[test]
    fn rdlength_mismatch_for_ptr_is_overrun() {
        let mut m = PTR_RESPONSE.to_vec();
        m[38] = 0x0B; // RDLENGTH 11
        m.push(0x00); // keep enough bytes so it is not a plain truncation
        assert_eq!(Message::parse(&m).unwrap_err(), Error::RdataNameOverrun);
    }

    #[test]
    fn header_flag_accessors() {
        // flags 0x7A0F: QR=0, opcode=15, AA=0, TC=1, rcode=15
        let h = Header { id: 0, flags: 0x7A0F, qdcount: 0, ancount: 0, nscount: 0, arcount: 0 };
        assert!(!h.is_response());
        assert_eq!(h.opcode(), 15);
        assert!(h.truncated());
        assert_eq!(h.rcode(), 15);
    }

    #[test]
    fn record_type_round_trip() {
        for v in [0u16, 1, 12, 16, 28, 33, 47, 255, 65535] {
            assert_eq!(RecordType::from_u16(v).to_u16(), v);
        }
        assert_eq!(RecordType::from_u16(99), RecordType::Other(99));
    }

    #[test]
    fn huge_counts_with_short_data_fail_fast() {
        // header only, but claims 65535 answers
        let m = [0, 0, 0x84, 0, 0, 0, 0xFF, 0xFF, 0, 0, 0, 0];
        assert_eq!(Message::parse(&m).unwrap_err(), Error::Truncated);
    }

    #[test]
    fn header_only_message_is_valid() {
        let m = Message::parse(&[0u8; 12]).unwrap();
        assert_eq!(m.questions().count(), 0);
        assert_eq!(m.records().count(), 0);
        assert!(Message::parse(&[0u8; 11]).is_err());
    }
}
