//! Streaming scanner for runs of a fill byte (erased flash, zero padding).

use crate::{Error, Region, RegionKind};

/// Bounded output for emitted regions: a caller slice plus a counter of
/// regions that did not fit.
#[derive(Debug)]
pub struct RegionSink<'a> {
    buf: &'a mut [Region],
    written: usize,
    dropped: u64,
}

impl<'a> RegionSink<'a> {
    /// Wraps a caller-provided buffer (e.g. `[Region::ZERO; 32]`).
    pub fn new(buf: &'a mut [Region]) -> Self {
        Self {
            buf,
            written: 0,
            dropped: 0,
        }
    }

    /// Stores `region`. Returns `false` (and counts it as dropped) when full.
    pub fn push(&mut self, region: Region) -> bool {
        if let Some(slot) = self.buf.get_mut(self.written) {
            *slot = region;
            self.written += 1;
            true
        } else {
            self.dropped = self.dropped.saturating_add(1);
            false
        }
    }

    /// Number of stored regions.
    #[must_use]
    pub fn written(&self) -> usize {
        self.written
    }

    /// Number of regions that did not fit (saturating).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Returns `true` if no further region can be stored.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.written >= self.buf.len()
    }

    /// Stored regions in emission order.
    #[must_use]
    pub fn as_slice(&self) -> &[Region] {
        self.buf.get(..self.written).unwrap_or(&[])
    }
}

/// Finds maximal runs of one fill byte of at least `min_len` bytes in a
/// stream delivered in arbitrary chunks.
///
/// Each maximal run is emitted exactly once, as a [`RegionKind::Fill`]
/// region with absolute offsets, independent of where chunk boundaries fall.
/// A run still open at the end of the stream is emitted by
/// [`FillRunScanner::finish`]. State is about 40 bytes; work is O(1) per byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FillRunScanner {
    fill: u8,
    min_len: u64,
    position: u64,
    run_start: Option<u64>,
}

impl FillRunScanner {
    /// Creates a scanner for `fill` bytes (e.g. `0xFF` for erased NOR flash)
    /// reporting runs of at least `min_len` bytes, starting at offset 0.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidMinLength`] if `min_len` is zero.
    pub const fn new(fill: u8, min_len: u64) -> Result<Self, Error> {
        if min_len == 0 {
            return Err(Error::InvalidMinLength);
        }
        Ok(Self {
            fill,
            min_len,
            position: 0,
            run_start: None,
        })
    }

    /// Returns a copy whose next byte has absolute offset `base` (for dumps
    /// that start at a flash address). Discards any open run, so call it
    /// before the first [`feed`](Self::feed).
    #[must_use]
    pub const fn with_base_offset(self, base: u64) -> Self {
        Self {
            position: base,
            run_start: None,
            ..self
        }
    }

    /// Absolute offset of the next byte to be fed.
    #[must_use]
    pub const fn position(&self) -> u64 {
        self.position
    }

    /// Scans the next chunk, emitting completed runs into `sink`.
    ///
    /// # Errors
    ///
    /// [`Error::OffsetOverflow`] if the stream position would exceed
    /// `u64::MAX`; the scanner state is unchanged in that case.
    pub fn feed(&mut self, chunk: &[u8], sink: &mut RegionSink<'_>) -> Result<(), Error> {
        let len = u64::try_from(chunk.len()).map_err(|_| Error::OffsetOverflow)?;
        let end = self.position.checked_add(len).ok_or(Error::OffsetOverflow)?;
        let mut offset = self.position;
        for &byte in chunk {
            if byte == self.fill {
                if self.run_start.is_none() {
                    self.run_start = Some(offset);
                }
            } else if let Some(start) = self.run_start.take() {
                self.emit(start, offset, sink);
            }
            // offset < end <= u64::MAX inside the loop, so this never saturates.
            offset = offset.saturating_add(1);
        }
        self.position = end;
        Ok(())
    }

    /// Ends the stream, emitting a run that reaches the last byte.
    ///
    /// The scanner may keep being fed afterwards; a new run then starts fresh.
    pub fn finish(&mut self, sink: &mut RegionSink<'_>) {
        if let Some(start) = self.run_start.take() {
            self.emit(start, self.position, sink);
        }
    }

    fn emit(&self, start: u64, end: u64, sink: &mut RegionSink<'_>) {
        let len = end.saturating_sub(start);
        if len >= self.min_len {
            // start + len = end <= u64::MAX, so construction cannot fail.
            if let Ok(region) = Region::new(start, len, RegionKind::Fill) {
                sink.push(region);
            }
        }
    }
}

/// Counters returned by [`scan_fill_runs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RunScanSummary {
    /// Runs written to the output slice.
    pub written: usize,
    /// Runs that did not fit (saturating).
    pub dropped: u64,
}

/// One-shot convenience over [`FillRunScanner`] for an in-memory image.
///
/// # Errors
///
/// [`Error::InvalidMinLength`] if `min_len` is zero.
pub fn scan_fill_runs(
    image: &[u8],
    fill: u8,
    min_len: u64,
    out: &mut [Region],
) -> Result<RunScanSummary, Error> {
    let mut scanner = FillRunScanner::new(fill, min_len)?;
    let mut sink = RegionSink::new(out);
    scanner.feed(image, &mut sink)?;
    scanner.finish(&mut sink);
    Ok(RunScanSummary {
        written: sink.written(),
        dropped: sink.dropped(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spans(regions: &[Region]) -> std::vec::Vec<(u64, u64)> {
        regions.iter().map(|r| (r.offset(), r.len())).collect()
    }

    #[test]
    fn finds_runs_with_min_len() {
        let img = [0x11, 0xFF, 0xFF, 0xFF, 0xFF, 0x22, 0xFF, 0xFF, 0x33];
        let mut out = [Region::ZERO; 4];
        let s = scan_fill_runs(&img, 0xFF, 3, &mut out).unwrap();
        assert_eq!(s, RunScanSummary { written: 1, dropped: 0 });
        assert_eq!(spans(&out[..1]), [(1, 4)]);
        assert_eq!(out[0].kind(), RegionKind::Fill);
        let s = scan_fill_runs(&img, 0xFF, 2, &mut out).unwrap();
        assert_eq!(s.written, 2);
        assert_eq!(spans(&out[..2]), [(1, 4), (6, 2)]);
    }

    #[test]
    fn runs_at_start_and_end_and_whole_image() {
        let img = [0u8, 0, 1, 0, 0];
        let mut out = [Region::ZERO; 4];
        let s = scan_fill_runs(&img, 0, 1, &mut out).unwrap();
        assert_eq!(spans(&out[..s.written]), [(0, 2), (3, 2)]);
        let s = scan_fill_runs(&[0xFF; 7], 0xFF, 7, &mut out).unwrap();
        assert_eq!(spans(&out[..s.written]), [(0, 7)]);
        let s = scan_fill_runs(&[0xFF; 7], 0xFF, 8, &mut out).unwrap();
        assert_eq!(s.written, 0);
        let s = scan_fill_runs(&[], 0xFF, 1, &mut out).unwrap();
        assert_eq!(s.written, 0);
    }

    #[test]
    fn zero_min_len_rejected() {
        assert_eq!(FillRunScanner::new(0, 0), Err(Error::InvalidMinLength));
        assert_eq!(
            scan_fill_runs(&[0], 0, 0, &mut []),
            Err(Error::InvalidMinLength)
        );
    }

    #[test]
    fn run_spanning_chunk_boundaries() {
        let mut buf = [Region::ZERO; 4];
        let mut sink = RegionSink::new(&mut buf);
        let mut s = FillRunScanner::new(0xFF, 4).unwrap();
        s.feed(&[1, 0xFF], &mut sink).unwrap();
        s.feed(&[0xFF], &mut sink).unwrap();
        s.feed(&[], &mut sink).unwrap();
        s.feed(&[0xFF, 0xFF, 2, 0xFF], &mut sink).unwrap();
        s.feed(&[0xFF, 0xFF, 0xFF], &mut sink).unwrap();
        assert_eq!(spans(sink.as_slice()), [(1, 4)]);
        s.finish(&mut sink);
        assert_eq!(spans(sink.as_slice()), [(1, 4), (6, 4)]);
        assert_eq!(s.position(), 10);
    }

    #[test]
    fn sink_overflow_counts_dropped() {
        let img = [0u8, 1, 0, 1, 0, 1, 0];
        let mut out = [Region::ZERO; 2];
        let s = scan_fill_runs(&img, 0, 1, &mut out).unwrap();
        assert_eq!(s, RunScanSummary { written: 2, dropped: 2 });
    }

    #[test]
    fn base_offset_and_overflow() {
        let mut buf = [Region::ZERO; 2];
        let mut sink = RegionSink::new(&mut buf);
        let mut s = FillRunScanner::new(0xFF, 1)
            .unwrap()
            .with_base_offset(u64::MAX - 2);
        s.feed(&[0xFF, 0xFF], &mut sink).unwrap();
        assert_eq!(s.position(), u64::MAX);
        // One more byte would exceed u64::MAX.
        assert_eq!(s.feed(&[0xFF], &mut sink), Err(Error::OffsetOverflow));
        assert_eq!(s.position(), u64::MAX);
        s.finish(&mut sink);
        let r = sink.as_slice()[0];
        assert_eq!((r.offset(), r.end()), (u64::MAX - 2, u64::MAX));
    }
}
