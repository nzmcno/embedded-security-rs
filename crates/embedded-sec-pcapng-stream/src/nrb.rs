//! Name Resolution Block records (draft-ietf-opsawg-pcapng-06, section 4.5).
//!
//! Addresses and names are identifiers (personal data): `Debug` output of
//! these types never prints them.

use core::fmt;

use crate::endian::{split_tlv, Endianness};
use crate::Error;

/// `nrb_record_end` record type.
pub const NRB_RECORD_END: u16 = 0x0000;
/// `nrb_record_ipv4` record type.
pub const NRB_RECORD_IPV4: u16 = 0x0001;
/// `nrb_record_ipv6` record type.
pub const NRB_RECORD_IPV6: u16 = 0x0002;
/// `nrb_record_eui48` record type.
pub const NRB_RECORD_EUI48: u16 = 0x0003;
/// `nrb_record_eui64` record type.
pub const NRB_RECORD_EUI64: u16 = 0x0004;

/// Name Resolution record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NameRecordType {
    /// IPv4 address (4 octets) followed by zero-terminated names.
    Ipv4,
    /// IPv6 address (16 octets) followed by zero-terminated names.
    Ipv6,
    /// EUI-48 address (6 octets) followed by zero-terminated names.
    Eui48,
    /// EUI-64 address (8 octets) followed by zero-terminated names.
    Eui64,
    /// Record type not defined by the draft; preserved, not interpreted.
    Unknown(u16),
}

impl NameRecordType {
    /// Maps a record type code (never `nrb_record_end`).
    #[must_use]
    pub const fn from_code(code: u16) -> Self {
        match code {
            NRB_RECORD_IPV4 => Self::Ipv4,
            NRB_RECORD_IPV6 => Self::Ipv6,
            NRB_RECORD_EUI48 => Self::Eui48,
            NRB_RECORD_EUI64 => Self::Eui64,
            other => Self::Unknown(other),
        }
    }

    /// Record type code.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Ipv4 => NRB_RECORD_IPV4,
            Self::Ipv6 => NRB_RECORD_IPV6,
            Self::Eui48 => NRB_RECORD_EUI48,
            Self::Eui64 => NRB_RECORD_EUI64,
            Self::Unknown(c) => c,
        }
    }

    /// Address length in octets for known types.
    #[must_use]
    pub const fn address_len(self) -> Option<usize> {
        match self {
            Self::Ipv4 => Some(4),
            Self::Ipv6 => Some(16),
            Self::Eui48 => Some(6),
            Self::Eui64 => Some(8),
            Self::Unknown(_) => None,
        }
    }
}

/// Validates the record list at the start of an NRB body.
///
/// Returns `(record_count, records_region, options_region)` where
/// `records_region` excludes the `nrb_record_end` record.
pub(crate) fn split_records(
    body: &[u8],
    e: Endianness,
    max_records: u16,
) -> Result<(u16, &[u8], &[u8]), Error> {
    let mut rest = body;
    let mut count: u16 = 0;
    // Bounded: each iteration consumes at least 4 octets or returns.
    loop {
        if rest.is_empty() {
            return Err(Error::MissingRecordEnd);
        }
        let (code, value, tail) = split_tlv(rest, e).ok_or(Error::TruncatedRecord)?;
        if code == NRB_RECORD_END {
            if !value.is_empty() {
                return Err(Error::InvalidRecord { record_type: code });
            }
            let records_len = body.len().saturating_sub(rest.len());
            let records = body.get(..records_len).unwrap_or(&[]);
            return Ok((count, records, tail));
        }
        if let Some(addr_len) = NameRecordType::from_code(code).address_len() {
            // Address plus at least one zero-terminated (possibly empty)
            // name; the last octet must terminate the last name.
            let min = addr_len.saturating_add(1);
            if value.len() < min || value.last() != Some(&0) {
                return Err(Error::InvalidRecord { record_type: code });
            }
        }
        if count >= max_records {
            return Err(Error::TooManyRecords);
        }
        count = count.saturating_add(1);
        rest = tail;
    }
}

/// A validated list of Name Resolution records.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NameRecords<'a> {
    bytes: &'a [u8],
    endian: Endianness,
    count: u16,
}

impl<'a> NameRecords<'a> {
    pub(crate) const fn new(bytes: &'a [u8], endian: Endianness, count: u16) -> Self {
        Self { bytes, endian, count }
    }

    /// Number of records, excluding `nrb_record_end`.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count as usize
    }

    /// `true` if the block holds only `nrb_record_end`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Iterates the records in order.
    #[must_use]
    pub fn iter(&self) -> NameRecordIter<'a> {
        NameRecordIter { rest: self.bytes, endian: self.endian }
    }
}

impl<'a> IntoIterator for &NameRecords<'a> {
    type Item = NameRecord<'a>;
    type IntoIter = NameRecordIter<'a>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl fmt::Debug for NameRecords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameRecords")
            .field("count", &self.count)
            .field("octets", &self.bytes.len())
            .finish()
    }
}

/// Iterator over validated Name Resolution records. `Debug` prints lengths
/// only.
#[derive(Clone)]
pub struct NameRecordIter<'a> {
    rest: &'a [u8],
    endian: Endianness,
}

impl fmt::Debug for NameRecordIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameRecordIter").field("remaining_octets", &self.rest.len()).finish()
    }
}

impl<'a> Iterator for NameRecordIter<'a> {
    type Item = NameRecord<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let Some((code, value, tail)) = split_tlv(self.rest, self.endian) else {
            self.rest = &[];
            return None;
        };
        if code == NRB_RECORD_END {
            self.rest = &[];
            return None;
        }
        self.rest = tail;
        Some(NameRecord { record_type: NameRecordType::from_code(code), value })
    }
}

impl core::iter::FusedIterator for NameRecordIter<'_> {}

/// One Name Resolution record. `Debug` prints type and length only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NameRecord<'a> {
    record_type: NameRecordType,
    value: &'a [u8],
}

impl<'a> NameRecord<'a> {
    /// Record type.
    #[must_use]
    pub const fn record_type(&self) -> NameRecordType {
        self.record_type
    }

    /// Raw record value without padding (address followed by names).
    #[must_use]
    pub const fn value(&self) -> &'a [u8] {
        self.value
    }

    /// Address octets for known record types.
    #[must_use]
    pub fn address(&self) -> Option<&'a [u8]> {
        let n = self.record_type.address_len()?;
        self.value.get(..n)
    }

    /// Iterates the zero-terminated names following the address (known
    /// types only; unknown types yield nothing). Names are raw octets and
    /// are not guaranteed to be valid UTF-8.
    #[must_use]
    pub fn names(&self) -> NameIter<'a> {
        let rest = self
            .record_type
            .address_len()
            .and_then(|n| self.value.get(n..))
            .unwrap_or(&[]);
        NameIter { rest }
    }
}

impl fmt::Debug for NameRecord<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameRecord")
            .field("record_type", &self.record_type)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Iterator over zero-terminated names of one record.
#[derive(Clone)]
pub struct NameIter<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for NameIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        // Only terminated names are yielded; bounded by the record length.
        let pos = self.rest.iter().position(|b| *b == 0)?;
        let (name, tail) = self.rest.split_at_checked(pos)?;
        self.rest = tail.get(1..).unwrap_or(&[]);
        Some(name)
    }
}

impl core::iter::FusedIterator for NameIter<'_> {}

impl fmt::Debug for NameIter<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NameIter").field("remaining_octets", &self.rest.len()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const LE: Endianness = Endianness::Little;

    fn rec(code: u16, value: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&code.to_le_bytes());
        v.extend_from_slice(&u16::try_from(value.len()).unwrap().to_le_bytes());
        v.extend_from_slice(value);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    #[test]
    fn end_only() {
        let b = rec(NRB_RECORD_END, &[]);
        let (n, recs, opts) = split_records(&b, LE, 4).unwrap();
        assert_eq!((n, recs.len(), opts.len()), (0, 0, 0));
    }

    #[test]
    fn ipv4_record_with_two_names_and_options_after() {
        // Documentation address 192.0.2.1 (RFC 5737), synthetic names.
        let mut b = rec(NRB_RECORD_IPV4, b"\xC0\x00\x02\x01a.test\0b\0");
        b.extend(rec(NRB_RECORD_END, &[]));
        b.extend_from_slice(&[0, 0, 0, 0]); // opt_endofopt
        let (n, recs, opts) = split_records(&b, LE, 4).unwrap();
        assert_eq!(n, 1);
        assert_eq!(opts, &[0, 0, 0, 0]);
        let records = NameRecords::new(recs, LE, n);
        let r = records.iter().next().unwrap();
        assert_eq!(r.record_type(), NameRecordType::Ipv4);
        assert_eq!(r.address(), Some(&[0xC0, 0x00, 0x02, 0x01][..]));
        let names: Vec<&[u8]> = r.names().collect();
        assert_eq!(names, [&b"a.test"[..], &b"b"[..]]);
        assert_eq!(records.iter().count(), 1);
    }

    #[test]
    fn eui48_locally_administered() {
        let mut b = rec(NRB_RECORD_EUI48, b"\x02\x00\x00\x00\x00\x01dut\0");
        b.extend(rec(NRB_RECORD_END, &[]));
        let (n, recs, _) = split_records(&b, LE, 4).unwrap();
        let r = NameRecords::new(recs, LE, n).iter().next().unwrap();
        assert_eq!(r.address().map(<[u8]>::len), Some(6));
        assert_eq!(r.names().next(), Some(&b"dut"[..]));
    }

    #[test]
    fn unknown_record_preserved() {
        let mut b = rec(0x7777, &[1, 2, 3]);
        b.extend(rec(NRB_RECORD_END, &[]));
        let (n, recs, _) = split_records(&b, LE, 4).unwrap();
        let r = NameRecords::new(recs, LE, n).iter().next().unwrap();
        assert_eq!(r.record_type(), NameRecordType::Unknown(0x7777));
        assert_eq!(r.value(), &[1, 2, 3]);
        assert_eq!(r.address(), None);
        assert_eq!(r.names().count(), 0);
    }

    #[test]
    fn malformed_records() {
        // No end record.
        let b = rec(NRB_RECORD_IPV4, b"\x7f\0\0\x01x\0");
        assert_eq!(split_records(&b, LE, 4), Err(Error::MissingRecordEnd));
        // Empty body.
        assert_eq!(split_records(&[], LE, 4), Err(Error::MissingRecordEnd));
        // Too short: address only.
        let mut b = rec(NRB_RECORD_IPV4, b"\x7f\0\0\x01");
        b.extend(rec(NRB_RECORD_END, &[]));
        assert_eq!(split_records(&b, LE, 4), Err(Error::InvalidRecord { record_type: 1 }));
        // Not zero-terminated.
        let mut b = rec(NRB_RECORD_IPV6, &[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, b'x']);
        b.extend(rec(NRB_RECORD_END, &[]));
        assert_eq!(split_records(&b, LE, 4), Err(Error::InvalidRecord { record_type: 2 }));
        // End record with a length.
        let b = rec(NRB_RECORD_END, &[0]);
        assert_eq!(split_records(&b, LE, 4), Err(Error::InvalidRecord { record_type: 0 }));
        // Truncated header.
        assert_eq!(split_records(&[1, 0], LE, 4), Err(Error::TruncatedRecord));
    }

    #[test]
    fn record_limit_boundaries() {
        let mut b = Vec::new();
        for _ in 0..2 {
            b.extend(rec(0x10, &[]));
        }
        b.extend(rec(NRB_RECORD_END, &[]));
        assert!(split_records(&b, LE, 2).is_ok());
        assert_eq!(split_records(&b, LE, 1), Err(Error::TooManyRecords));
    }

    #[test]
    fn debug_hides_addresses() {
        let mut b = rec(NRB_RECORD_IPV4, b"\xC0\x00\x02\x01host\0");
        b.extend(rec(NRB_RECORD_END, &[]));
        let (n, recs, _) = split_records(&b, LE, 4).unwrap();
        let r = NameRecords::new(recs, LE, n).iter().next().unwrap();
        let s = std::format!("{r:?}");
        assert!(!s.contains("192"));
        assert!(!s.contains("host"));
    }
}
