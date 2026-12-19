//! Allocation-free streaming classic pcap writer.

use core::fmt;

use crate::header::{FILE_HEADER_LEN, RECORD_HEADER_LEN};
use crate::{ByteSink, Error, PcapHeader, RecordHeader, Timestamp, WriteError};

/// Streaming classic pcap writer over any [`ByteSink`].
///
/// - Data longer than the header's SnapLen is truncated; the record keeps the
///   caller's original length, as draft-ietf-opsawg-pcap §5 requires.
/// - With sinks that report capacity (e.g. [`SliceSink`](crate::SliceSink)),
///   each header/record is written completely or not at all.
/// - Counters saturate instead of overflowing.
///
/// For chunked output, size each chunk to at least
/// `RECORD_HEADER_LEN + snaplen` bytes so every record fits an empty chunk.
pub struct PcapWriter<S: ByteSink> {
    sink: S,
    header: PcapHeader,
    records: u32,
    truncated: u32,
    bytes: u64,
}

fn ensure_capacity<S: ByteSink>(sink: &S, needed: usize) -> Result<(), WriteError<S::Error>> {
    match sink.remaining_capacity() {
        Some(available) if available < needed => {
            Err(WriteError::InsufficientCapacity { needed, available })
        }
        _ => Ok(()),
    }
}

impl<S: ByteSink> PcapWriter<S> {
    /// Writes the 24-byte file header to `sink` and returns the writer.
    ///
    /// # Errors
    ///
    /// [`WriteError::InsufficientCapacity`] (nothing written) or
    /// [`WriteError::Sink`].
    pub fn new(mut sink: S, header: PcapHeader) -> Result<Self, WriteError<S::Error>> {
        ensure_capacity(&sink, FILE_HEADER_LEN)?;
        sink.write_all(&header.encode()).map_err(WriteError::Sink)?;
        Ok(Self {
            sink,
            header,
            records: 0,
            truncated: 0,
            bytes: FILE_HEADER_LEN as u64,
        })
    }

    /// Creates a writer that appends records without writing a file header,
    /// for continuing a stream whose header was already emitted (for example in
    /// an earlier chunk or before a reboot). `header` must match what was written.
    #[must_use]
    pub fn resume(sink: S, header: PcapHeader) -> Self {
        Self {
            sink,
            header,
            records: 0,
            truncated: 0,
            bytes: 0,
        }
    }

    /// Writes one packet whose original length equals `data.len()`.
    ///
    /// # Errors
    ///
    /// See [`PcapWriter::write_record`].
    pub fn write_packet(
        &mut self,
        timestamp: Timestamp,
        data: &[u8],
    ) -> Result<RecordHeader, WriteError<S::Error>> {
        let len = u32::try_from(data.len()).map_err(|_| WriteError::Format(Error::LengthOverflow))?;
        self.write_record(timestamp, data, len)
    }

    /// Writes one record.
    ///
    /// `data` is the captured bytes available to the caller (possibly already
    /// shortened by the radio or driver) and `original_len` the length of the
    /// packet on the wire or air. Data beyond SnapLen is dropped. Returns the
    /// record header that was written.
    ///
    /// # Errors
    ///
    /// - [`WriteError::Format`] with [`Error::LengthOverflow`] if `data` is
    ///   longer than `u32::MAX`, or [`Error::OriginalBelowCaptured`] if
    ///   `original_len < data.len()`; nothing is written.
    /// - [`WriteError::InsufficientCapacity`]; nothing is written.
    /// - [`WriteError::Sink`]; the sink may hold a partial record.
    pub fn write_record(
        &mut self,
        timestamp: Timestamp,
        data: &[u8],
        original_len: u32,
    ) -> Result<RecordHeader, WriteError<S::Error>> {
        let data_len = u32::try_from(data.len()).map_err(|_| WriteError::Format(Error::LengthOverflow))?;
        if original_len < data_len {
            return Err(WriteError::Format(Error::OriginalBelowCaptured));
        }
        let captured_len = data_len.min(self.header.snaplen());
        // captured_len <= data.len(), so the conversion and slice succeed; the
        // fallbacks only keep the code panic-free.
        let stored_len = usize::try_from(captured_len).map_err(|_| WriteError::Format(Error::LengthOverflow))?;
        let stored = data.get(..stored_len).ok_or(WriteError::Format(Error::LengthOverflow))?;
        let record = RecordHeader {
            timestamp,
            captured_len,
            original_len,
        };
        let needed = RECORD_HEADER_LEN
            .checked_add(stored_len)
            .ok_or(WriteError::Format(Error::LengthOverflow))?;
        ensure_capacity(&self.sink, needed)?;
        self.sink
            .write_all(&record.encode(&self.header))
            .map_err(WriteError::Sink)?;
        self.sink.write_all(stored).map_err(WriteError::Sink)?;
        self.records = self.records.saturating_add(1);
        if record.is_truncated() {
            self.truncated = self.truncated.saturating_add(1);
        }
        self.bytes = self.bytes.saturating_add(needed as u64);
        Ok(record)
    }

    /// The file header in use.
    #[must_use]
    pub fn header(&self) -> &PcapHeader {
        &self.header
    }

    /// Records written by this writer (saturating).
    #[must_use]
    pub fn records_written(&self) -> u32 {
        self.records
    }

    /// Records whose stored data is shorter than their original length (saturating).
    #[must_use]
    pub fn truncated_records(&self) -> u32 {
        self.truncated
    }

    /// Bytes written by this writer, including the file header if it wrote one (saturating).
    #[must_use]
    pub fn bytes_written(&self) -> u64 {
        self.bytes
    }

    /// Shared access to the sink (e.g. [`SliceSink::filled`](crate::SliceSink::filled)).
    #[must_use]
    pub fn sink(&self) -> &S {
        &self.sink
    }

    /// Mutable access to the sink (e.g. [`SliceSink::clear`](crate::SliceSink::clear)).
    pub fn sink_mut(&mut self) -> &mut S {
        &mut self.sink
    }

    /// Consumes the writer and returns the sink.
    pub fn into_sink(self) -> S {
        self.sink
    }
}

impl<S: ByteSink> fmt::Debug for PcapWriter<S> {
    // The sink may hold packet bytes: print configuration and counters only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PcapWriter")
            .field("header", &self.header)
            .field("records", &self.records)
            .field("truncated", &self.truncated)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LinkType, SliceSink};

    fn ts(secs: u32) -> Timestamp {
        Timestamp::new(secs, 0).unwrap()
    }

    #[test]
    fn writes_header_then_record() {
        let mut buf = [0u8; 64];
        let header = PcapHeader::new(LinkType::Ethernet, 1500).unwrap();
        let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
        let rec = w.write_packet(ts(1), &[0xAB; 4]).unwrap();
        assert_eq!(rec.captured_len, 4);
        assert_eq!(rec.original_len, 4);
        assert_eq!(w.records_written(), 1);
        assert_eq!(w.bytes_written(), 24 + 16 + 4);
        let out = w.sink().filled();
        assert_eq!(out.len(), 44);
        assert_eq!(&out[..24], &header.encode());
        // captured_len at record offset 8..12, original_len at 12..16 (LE).
        assert_eq!(&out[24 + 8..24 + 16], &[4, 0, 0, 0, 4, 0, 0, 0]);
        assert_eq!(&out[40..44], &[0xAB; 4]);
    }

    #[test]
    fn snaplen_truncation_keeps_original_len() {
        let mut buf = [0u8; 64];
        let header = PcapHeader::new(LinkType::Ethernet, 3).unwrap();
        let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
        let rec = w.write_record(ts(0), &[1, 2, 3, 4, 5], 60).unwrap();
        assert_eq!(rec.captured_len, 3);
        assert_eq!(rec.original_len, 60);
        assert_eq!(w.truncated_records(), 1);
        let out = w.sink().filled();
        assert_eq!(out.len(), 24 + 16 + 3);
        assert_eq!(&out[40..], &[1, 2, 3]);
    }

    #[test]
    fn snaplen_boundaries() {
        for (len, expect) in [(0usize, 0u32), (1, 1), (9, 9), (10, 10), (11, 10)] {
            let mut buf = [0u8; 64];
            let header = PcapHeader::new(LinkType::Raw, 10).unwrap();
            let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
            let data = [7u8; 11];
            let rec = w.write_packet(ts(0), &data[..len]).unwrap();
            assert_eq!(rec.captured_len, expect, "len {len}");
            assert_eq!(rec.original_len as usize, len);
        }
    }

    #[test]
    fn original_below_captured_rejected() {
        let mut buf = [0u8; 64];
        let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
        let err = w.write_record(ts(0), &[0; 10], 9).unwrap_err();
        assert_eq!(err, WriteError::Format(Error::OriginalBelowCaptured));
        assert_eq!(w.sink().len(), 24);
        assert_eq!(w.records_written(), 0);
    }

    #[test]
    fn insufficient_capacity_writes_nothing() {
        let mut buf = [0u8; 24 + 16 + 3];
        let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
        let err = w.write_packet(ts(0), &[0; 4]).unwrap_err();
        assert_eq!(err, WriteError::InsufficientCapacity { needed: 20, available: 19 });
        assert_eq!(w.sink().len(), 24);
        // Exactly fitting record succeeds.
        w.write_packet(ts(0), &[0; 3]).unwrap();
        assert_eq!(w.sink().remaining_capacity(), Some(0));
    }

    #[test]
    fn header_does_not_fit() {
        let mut buf = [0u8; 23];
        let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let err = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap_err();
        assert_eq!(err, WriteError::InsufficientCapacity { needed: 24, available: 23 });
    }

    #[test]
    fn chunked_streaming_with_clear() {
        let mut buf = [0u8; 24 + 20];
        let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let mut w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
        w.write_packet(ts(1), &[1; 4]).unwrap();
        // Chunk full: the next record does not fit.
        assert!(matches!(
            w.write_packet(ts(2), &[2; 4]),
            Err(WriteError::InsufficientCapacity { .. })
        ));
        let mut collected = std::vec::Vec::new();
        collected.extend_from_slice(w.sink().filled());
        w.sink_mut().clear();
        w.write_packet(ts(2), &[2; 4]).unwrap();
        collected.extend_from_slice(w.sink().filled());
        assert_eq!(collected.len(), 24 + 2 * 20);
        assert_eq!(w.records_written(), 2);
    }

    #[test]
    fn resume_writes_no_header() {
        let mut buf = [0u8; 32];
        let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let mut w = PcapWriter::resume(SliceSink::new(&mut buf), header);
        w.write_packet(ts(0), &[9]).unwrap();
        assert_eq!(w.sink().len(), 17);
        assert_eq!(w.bytes_written(), 17);
    }

    #[test]
    fn debug_hides_sink_contents() {
        let mut buf = [0u8; 64];
        let header = PcapHeader::new(LinkType::Ethernet, 100).unwrap();
        let w = PcapWriter::new(SliceSink::new(&mut buf), header).unwrap();
        let text = std::format!("{w:?}");
        assert!(text.contains("records"));
        assert!(!text.contains("SliceSink"));
    }
}
