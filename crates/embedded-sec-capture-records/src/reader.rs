//! Bounded, zero-copy classic pcap reader and validator.

use core::fmt;
use core::iter::FusedIterator;

use crate::header::{DEFAULT_SNAPLEN, FILE_HEADER_LEN, RECORD_HEADER_LEN};
use crate::{Error, PcapHeader, RecordHeader, Timestamp};

/// Limits applied while reading untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReadLimits {
    /// Largest accepted captured length per record, independent of the file's
    /// own SnapLen (which is also enforced).
    pub max_caplen: u32,
    /// Largest number of records the reader yields before reporting
    /// [`Error::TooManyRecords`].
    pub max_records: u32,
}

impl ReadLimits {
    /// Creates limits.
    #[must_use]
    pub const fn new(max_caplen: u32, max_records: u32) -> Self {
        Self {
            max_caplen,
            max_records,
        }
    }
}

impl Default for ReadLimits {
    /// `max_caplen = 262_144`, `max_records = u32::MAX` (bounded by input size anyway).
    fn default() -> Self {
        Self::new(DEFAULT_SNAPLEN, u32::MAX)
    }
}

/// One record borrowed from the input.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PcapRecord<'a> {
    /// Record header as stored. `original_len` may be smaller than
    /// `captured_len` in files produced by non-conforming writers; it is not
    /// adjusted.
    pub header: RecordHeader,
    /// Captured bytes (`header.captured_len` bytes).
    pub data: &'a [u8],
}

impl fmt::Debug for PcapRecord<'_> {
    // Packet bytes may contain identifiers: print lengths only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapRecord")
            .field("header", &self.header)
            .field("data_len", &self.data.len())
            .finish()
    }
}

/// Lazy iterator over the records of a classic pcap byte slice.
///
/// Yields `Result<PcapRecord, Error>` and stops after the first error
/// (the iterator is fused). Never reads outside `input`.
pub struct PcapReader<'a> {
    header: PcapHeader,
    rest: &'a [u8],
    limits: ReadLimits,
    count: u32,
    offset: usize,
    done: bool,
}

impl<'a> PcapReader<'a> {
    /// Parses the file header and prepares to iterate over records.
    ///
    /// # Errors
    ///
    /// Any header error from [`PcapHeader::parse`].
    pub fn new(input: &'a [u8], limits: ReadLimits) -> Result<Self, Error> {
        let header = PcapHeader::parse(input)?;
        let rest = input.get(FILE_HEADER_LEN..).ok_or(Error::Truncated)?;
        Ok(Self {
            header,
            rest,
            limits,
            count: 0,
            offset: FILE_HEADER_LEN,
            done: false,
        })
    }

    /// The validated file header.
    #[must_use]
    pub fn header(&self) -> &PcapHeader {
        &self.header
    }

    /// Records yielded so far.
    #[must_use]
    pub fn records_read(&self) -> u32 {
        self.count
    }

    /// Byte offset (from the start of the input) of the next record; after an
    /// error, the offset of the record that failed.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }

    fn next_record(&mut self) -> Result<Option<PcapRecord<'a>>, Error> {
        let rest: &'a [u8] = self.rest;
        if rest.is_empty() {
            return Ok(None);
        }
        if self.count >= self.limits.max_records {
            return Err(Error::TooManyRecords);
        }
        let header = RecordHeader::parse(rest, &self.header)?;
        if header.captured_len > self.header.snaplen() {
            return Err(Error::CapturedExceedsSnaplen);
        }
        if header.captured_len > self.limits.max_caplen {
            return Err(Error::CapturedExceedsLimit);
        }
        let cap = usize::try_from(header.captured_len).map_err(|_| Error::LengthOverflow)?;
        let end = RECORD_HEADER_LEN.checked_add(cap).ok_or(Error::LengthOverflow)?;
        let data = rest.get(RECORD_HEADER_LEN..end).ok_or(Error::Truncated)?;
        self.rest = rest.get(end..).unwrap_or(&[]);
        self.offset = self.offset.saturating_add(end);
        self.count = self.count.saturating_add(1);
        Ok(Some(PcapRecord { header, data }))
    }
}

impl<'a> Iterator for PcapReader<'a> {
    type Item = Result<PcapRecord<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        match self.next_record() {
            Ok(Some(record)) => Some(Ok(record)),
            Ok(None) => {
                self.done = true;
                None
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl FusedIterator for PcapReader<'_> {}

impl fmt::Debug for PcapReader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapReader")
            .field("header", &self.header)
            .field("remaining", &self.rest.len())
            .field("records_read", &self.count)
            .field("offset", &self.offset)
            .field("done", &self.done)
            .finish()
    }
}

/// Result of [`validate_pcap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct PcapSummary {
    /// The file header.
    pub header: PcapHeader,
    /// Number of records.
    pub records: u32,
    /// Records whose original length exceeds the captured length.
    pub truncated_records: u32,
    /// Records whose original length is smaller than the captured length
    /// (non-conforming but tolerated).
    pub original_below_captured: u32,
    /// Records whose timestamp is earlier than the previous record's.
    pub out_of_order_timestamps: u32,
    /// Sum of captured lengths (saturating).
    pub captured_bytes: u64,
    /// Timestamp of the first record, if any.
    pub first_timestamp: Option<Timestamp>,
    /// Timestamp of the last record, if any.
    pub last_timestamp: Option<Timestamp>,
}

/// Validates a complete classic pcap byte slice and summarises it.
///
/// Work is bounded by `input.len()` and `limits.max_records`.
///
/// # Errors
///
/// The first error encountered (see [`PcapReader`]).
pub fn validate_pcap(input: &[u8], limits: ReadLimits) -> Result<PcapSummary, Error> {
    let reader = PcapReader::new(input, limits)?;
    let mut summary = PcapSummary {
        header: *reader.header(),
        records: 0,
        truncated_records: 0,
        original_below_captured: 0,
        out_of_order_timestamps: 0,
        captured_bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
    };
    for item in reader {
        let record = item?;
        let h = record.header;
        summary.records = summary.records.saturating_add(1);
        if h.is_truncated() {
            summary.truncated_records = summary.truncated_records.saturating_add(1);
        }
        if h.original_len < h.captured_len {
            summary.original_below_captured = summary.original_below_captured.saturating_add(1);
        }
        if let Some(prev) = summary.last_timestamp {
            if h.timestamp < prev {
                summary.out_of_order_timestamps = summary.out_of_order_timestamps.saturating_add(1);
            }
        }
        if summary.first_timestamp.is_none() {
            summary.first_timestamp = Some(h.timestamp);
        }
        summary.last_timestamp = Some(h.timestamp);
        summary.captured_bytes = summary.captured_bytes.saturating_add(u64::from(h.captured_len));
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LinkType;

    /// Builds a little-endian µs file: header (snaplen 8, Ethernet) + records.
    fn file_with(records: &[(u32, u32, u32, u32, &[u8])]) -> std::vec::Vec<u8> {
        let header = PcapHeader::new(LinkType::Ethernet, 8).unwrap();
        let mut out = std::vec::Vec::from(header.encode());
        for (secs, usec, caplen, origlen, data) in records {
            out.extend_from_slice(&secs.to_le_bytes());
            out.extend_from_slice(&usec.to_le_bytes());
            out.extend_from_slice(&caplen.to_le_bytes());
            out.extend_from_slice(&origlen.to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    #[test]
    fn empty_file_has_no_records() {
        let f = file_with(&[]);
        let mut r = PcapReader::new(&f, ReadLimits::default()).unwrap();
        assert!(r.next().is_none());
        assert!(r.next().is_none());
        let s = validate_pcap(&f, ReadLimits::default()).unwrap();
        assert_eq!(s.records, 0);
        assert_eq!(s.first_timestamp, None);
    }

    #[test]
    fn reads_records_in_order() {
        let f = file_with(&[(1, 5, 2, 2, &[0xAA, 0xBB]), (2, 0, 0, 10, &[])]);
        let mut r = PcapReader::new(&f, ReadLimits::default()).unwrap();
        let a = r.next().unwrap().unwrap();
        assert_eq!(a.data, &[0xAA, 0xBB]);
        assert_eq!(a.header.timestamp.subsec_micros(), 5);
        let b = r.next().unwrap().unwrap();
        assert_eq!(b.data.len(), 0);
        assert!(b.header.is_truncated());
        assert!(r.next().is_none());
        assert_eq!(r.records_read(), 2);
        assert_eq!(r.offset(), f.len());
    }

    #[test]
    fn caplen_equal_snaplen_ok_and_above_rejected() {
        let f = file_with(&[(0, 0, 8, 8, &[0; 8])]);
        assert!(validate_pcap(&f, ReadLimits::default()).is_ok());
        let f = file_with(&[(0, 0, 9, 9, &[0; 9])]);
        assert_eq!(validate_pcap(&f, ReadLimits::default()), Err(Error::CapturedExceedsSnaplen));
    }

    #[test]
    fn caplen_above_limit_rejected() {
        let f = file_with(&[(0, 0, 5, 5, &[0; 5])]);
        assert!(validate_pcap(&f, ReadLimits::new(5, 10)).is_ok());
        assert_eq!(validate_pcap(&f, ReadLimits::new(4, 10)), Err(Error::CapturedExceedsLimit));
    }

    #[test]
    fn truncated_record_header_and_data() {
        let full = file_with(&[(0, 0, 4, 4, &[1, 2, 3, 4])]);
        for cut in 1..(16 + 4) {
            let f = &full[..full.len() - cut];
            assert_eq!(validate_pcap(f, ReadLimits::default()), Err(Error::Truncated), "cut {cut}");
        }
    }

    #[test]
    fn huge_caplen_does_not_overflow() {
        // caplen 0xFFFF_FFFF is rejected by the snaplen check before any slicing.
        let f = file_with(&[(0, 0, u32::MAX, u32::MAX, &[])]);
        assert_eq!(validate_pcap(&f, ReadLimits::default()), Err(Error::CapturedExceedsSnaplen));
    }

    #[test]
    fn record_limit_enforced() {
        let f = file_with(&[(0, 0, 0, 0, &[]), (0, 0, 0, 0, &[]), (0, 0, 0, 0, &[])]);
        assert!(validate_pcap(&f, ReadLimits::new(8, 3)).is_ok());
        assert_eq!(validate_pcap(&f, ReadLimits::new(8, 2)), Err(Error::TooManyRecords));
        assert_eq!(validate_pcap(&f, ReadLimits::new(8, 0)), Err(Error::TooManyRecords));
    }

    #[test]
    fn invalid_microseconds_rejected() {
        let f = file_with(&[(0, 1_000_000, 0, 0, &[])]);
        assert_eq!(validate_pcap(&f, ReadLimits::default()), Err(Error::InvalidSubsecond));
    }

    #[test]
    fn iterator_fuses_after_error() {
        let f = file_with(&[(0, 0, 9, 9, &[0; 9]), (0, 0, 0, 0, &[])]);
        let mut r = PcapReader::new(&f, ReadLimits::default()).unwrap();
        assert_eq!(r.next().map(|x| x.map(|_| ())), Some(Err(Error::CapturedExceedsSnaplen)));
        assert!(r.next().is_none());
        assert_eq!(r.offset(), FILE_HEADER_LEN);
    }

    #[test]
    fn summary_counts() {
        let f = file_with(&[
            (5, 0, 2, 4, &[1, 2]),   // truncated
            (4, 0, 2, 1, &[3, 4]),   // out of order, original < captured
            (6, 0, 1, 1, &[5]),
        ]);
        let s = validate_pcap(&f, ReadLimits::default()).unwrap();
        assert_eq!(s.records, 3);
        assert_eq!(s.truncated_records, 1);
        assert_eq!(s.original_below_captured, 1);
        assert_eq!(s.out_of_order_timestamps, 1);
        assert_eq!(s.captured_bytes, 5);
        assert_eq!(s.first_timestamp.map(|t| t.secs()), Some(5));
        assert_eq!(s.last_timestamp.map(|t| t.secs()), Some(6));
    }

    #[test]
    fn record_debug_hides_bytes() {
        let f = file_with(&[(0, 0, 1, 1, &[0x5A])]);
        let rec = PcapReader::new(&f, ReadLimits::default()).unwrap().next().unwrap().unwrap();
        let text = std::format!("{rec:?}");
        assert!(text.contains("data_len: 1"));
    }
}
