//! Byte-class diagnostics and chunk-timing (traffic) diagnostics.

use crate::error::Error;

/// Counters maintained by [`crate::LineFramer`]. All counters saturate.
///
/// Byte classes are counted over *data* bytes (delimiters excluded, discarded overflow bytes
/// included): NUL, 0xFF, other ASCII control bytes (0x01–0x1F except TAB/LF/CR, plus DEL 0x7F)
/// and high bytes 0x80–0xFE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct LineDiagnostics {
    /// All bytes consumed.
    pub bytes: u64,
    /// Bytes that formed delimiters (a CRLF pair counts 2).
    pub delimiter_bytes: u64,
    /// Data bytes classified (stored or discarded).
    pub data_bytes: u64,
    /// Records emitted.
    pub records: u64,
    /// Records truncated by [`crate::OverflowPolicy::Truncate`].
    pub overlong_records: u32,
    /// Records ended by [`crate::OverflowPolicy::Split`].
    pub split_records: u32,
    /// Records emitted by `flush` without a delimiter.
    pub unterminated_records: u32,
    /// Bytes discarded by truncation.
    pub discarded_bytes: u64,
    /// Records that are not valid UTF-8 (checked before redaction).
    pub invalid_utf8_records: u32,
    /// Values masked by redaction.
    pub redacted_values: u32,
    /// 0x00 data bytes.
    pub nul_bytes: u64,
    /// 0xFF data bytes.
    pub ff_bytes: u64,
    /// ASCII control data bytes other than NUL, TAB, LF, CR (DEL included).
    pub control_bytes: u64,
    /// Data bytes 0x80–0xFE.
    pub high_bytes: u64,
}

impl LineDiagnostics {
    pub(crate) fn classify(&mut self, b: u8) {
        self.data_bytes = self.data_bytes.saturating_add(1);
        let counter = match b {
            0x00 => &mut self.nul_bytes,
            0xFF => &mut self.ff_bytes,
            b'\t' | b'\n' | b'\r' => return,
            0x01..=0x1F | 0x7F => &mut self.control_bytes,
            0x80..=0xFE => &mut self.high_bytes,
            _ => return,
        };
        *counter = counter.saturating_add(1);
    }

    /// Permille of data bytes that are 0x00 or 0xFF (0 when no data bytes were seen).
    #[must_use]
    pub fn garbage_permille(&self) -> u16 {
        if self.data_bytes == 0 {
            return 0;
        }
        let garbage = u128::from(self.nul_bytes) + u128::from(self.ff_bytes);
        let permille = garbage * 1000 / u128::from(self.data_bytes);
        u16::try_from(permille.min(1000)).unwrap_or(1000)
    }

    /// **Heuristic**: `true` if at least `min_data_bytes` data bytes were seen and the 0x00/0xFF
    /// ratio is at least `threshold_permille`. Text consoles rarely emit these bytes; a receiver
    /// sampling at the wrong baud rate, or a line in break/idle-low state, often produces them.
    /// A positive result *suggests* checking the link settings; it is not a detection and
    /// binary protocols legitimately trigger it.
    #[must_use]
    pub fn baud_mismatch_suspected(&self, min_data_bytes: u64, threshold_permille: u16) -> bool {
        self.data_bytes >= min_data_bytes.max(1) && self.garbage_permille() >= threshold_permille
    }
}

/// Counters from [`TrafficMonitor`]. All counters saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct TrafficStats {
    /// Non-empty chunks observed.
    pub chunks: u64,
    /// Bytes observed.
    pub bytes: u64,
    /// Gaps between consecutive chunks of at least the idle threshold.
    pub idle_gaps: u32,
    /// Longest gap between consecutive chunks, in ms.
    pub longest_gap_ms: u64,
    /// Chunks whose timestamp was earlier than a previous one (ignored for gaps).
    pub clock_regressions: u32,
    /// Largest byte count seen in one rate window.
    pub max_window_bytes: u64,
    /// Timestamp of the first chunk.
    pub first_ms: Option<u64>,
    /// Latest (highest) timestamp seen.
    pub last_ms: Option<u64>,
}

/// Chunk-arrival diagnostics: idle gaps, clock regressions and burst rate.
///
/// Call [`TrafficMonitor::observe`] once per received chunk with the caller's monotonic
/// millisecond clock. Empty chunks are ignored. The burst rate uses tumbling windows that start
/// at the first chunk after the previous window expired; it approximates, and can under-report,
/// the true sliding-window peak.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrafficMonitor {
    idle_gap_ms: u64,
    window_ms: u64,
    window_start: Option<u64>,
    window_bytes: u64,
    stats: TrafficStats,
}

impl TrafficMonitor {
    /// Creates a monitor counting gaps of at least `idle_gap_ms` and measuring bytes per
    /// `window_ms`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidWindow`] if either value is zero.
    pub const fn new(idle_gap_ms: u64, window_ms: u64) -> Result<Self, Error> {
        if idle_gap_ms == 0 || window_ms == 0 {
            return Err(Error::InvalidWindow);
        }
        Ok(Self {
            idle_gap_ms,
            window_ms,
            window_start: None,
            window_bytes: 0,
            stats: TrafficStats {
                chunks: 0,
                bytes: 0,
                idle_gaps: 0,
                longest_gap_ms: 0,
                clock_regressions: 0,
                max_window_bytes: 0,
                first_ms: None,
                last_ms: None,
            },
        })
    }

    /// Records a chunk of `len` bytes received at `now_ms`.
    pub fn observe(&mut self, len: usize, now_ms: u64) {
        if len == 0 {
            return;
        }
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        let s = &mut self.stats;
        s.chunks = s.chunks.saturating_add(1);
        s.bytes = s.bytes.saturating_add(len);
        if s.first_ms.is_none() {
            s.first_ms = Some(now_ms);
        }
        match s.last_ms {
            Some(last) if now_ms < last => {
                s.clock_regressions = s.clock_regressions.saturating_add(1);
            }
            Some(last) => {
                let gap = now_ms - last;
                if gap >= self.idle_gap_ms {
                    s.idle_gaps = s.idle_gaps.saturating_add(1);
                }
                s.longest_gap_ms = s.longest_gap_ms.max(gap);
                s.last_ms = Some(now_ms);
            }
            None => s.last_ms = Some(now_ms),
        }
        let in_window = match self.window_start {
            Some(start) => now_ms < start.saturating_add(self.window_ms),
            None => false,
        };
        if in_window {
            self.window_bytes = self.window_bytes.saturating_add(len);
        } else {
            self.window_start = Some(now_ms);
            self.window_bytes = len;
        }
        self.stats.max_window_bytes = self.stats.max_window_bytes.max(self.window_bytes);
    }

    /// Counters so far.
    #[must_use]
    pub const fn stats(&self) -> &TrafficStats {
        &self.stats
    }

    /// Peak burst rate in bytes per second derived from the largest window count.
    #[must_use]
    pub fn peak_bytes_per_second(&self) -> u64 {
        let rate = u128::from(self.stats.max_window_bytes) * 1000 / u128::from(self.window_ms.max(1));
        u64::try_from(rate).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_byte_classes() {
        let mut d = LineDiagnostics::default();
        for b in [0x00, 0xFF, b'\t', b'\r', b'\n', 0x01, 0x1B, 0x7F, 0x80, 0xFE, b'a', b' '] {
            d.classify(b);
        }
        assert_eq!(d.data_bytes, 12);
        assert_eq!(d.nul_bytes, 1);
        assert_eq!(d.ff_bytes, 1);
        assert_eq!(d.control_bytes, 3);
        assert_eq!(d.high_bytes, 2);
        // (1 + 1) * 1000 / 12 = 166.
        assert_eq!(d.garbage_permille(), 166);
    }

    #[test]
    fn baud_heuristic() {
        let mut d = LineDiagnostics::default();
        assert_eq!(d.garbage_permille(), 0);
        assert!(!d.baud_mismatch_suspected(0, 0));
        for _ in 0..90 {
            d.classify(0xFF);
        }
        for _ in 0..10 {
            d.classify(b'x');
        }
        assert_eq!(d.garbage_permille(), 900);
        assert!(d.baud_mismatch_suspected(64, 500));
        assert!(!d.baud_mismatch_suspected(101, 500));
        assert!(!d.baud_mismatch_suspected(64, 901));
    }

    #[test]
    fn traffic_gaps_regressions_and_rate() {
        assert_eq!(TrafficMonitor::new(0, 1), Err(Error::InvalidWindow));
        assert_eq!(TrafficMonitor::new(1, 0), Err(Error::InvalidWindow));
        let mut m = TrafficMonitor::new(100, 1000).unwrap();
        m.observe(10, 0);
        m.observe(0, 5); // ignored
        m.observe(20, 50); // gap 50, same window
        m.observe(5, 300); // gap 250 -> idle
        m.observe(7, 200); // regression
        m.observe(1, 1500); // gap 1200 -> idle, new window
        let s = *m.stats();
        assert_eq!(s.chunks, 5);
        assert_eq!(s.bytes, 43);
        assert_eq!(s.idle_gaps, 2);
        assert_eq!(s.longest_gap_ms, 1200);
        assert_eq!(s.clock_regressions, 1);
        // Window [0, 1000): 10 + 20 + 5 + 7 = 42.
        assert_eq!(s.max_window_bytes, 42);
        assert_eq!(m.peak_bytes_per_second(), 42);
        assert_eq!(s.first_ms, Some(0));
        assert_eq!(s.last_ms, Some(1500));
    }

    #[test]
    fn traffic_extremes() {
        let mut m = TrafficMonitor::new(u64::MAX, u64::MAX).unwrap();
        m.observe(usize::MAX, u64::MAX);
        m.observe(usize::MAX, 0);
        assert_eq!(m.stats().clock_regressions, 1);
        assert_eq!(m.stats().bytes, u64::MAX);
    }
}
