//! Sliding-window entropy profiles and low/high entropy run classification.

use crate::bits::EntropyBits;
use crate::error::Error;
use crate::histogram::ByteHistogram;

/// Window size and step for [`entropy_profile`], both non-zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WindowConfig {
    window: usize,
    step: usize,
}

impl WindowConfig {
    /// Creates a configuration.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidWindow`] when `window` or `step` is zero.
    pub const fn new(window: usize, step: usize) -> Result<Self, Error> {
        if window == 0 || step == 0 {
            Err(Error::InvalidWindow)
        } else {
            Ok(Self { window, step })
        }
    }

    /// Window size in bytes.
    #[must_use]
    pub const fn window(&self) -> usize {
        self.window
    }

    /// Distance between window starts in bytes.
    #[must_use]
    pub const fn step(&self) -> usize {
        self.step
    }
}

/// Entropy of one window of the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct WindowEntropy {
    /// Offset of the first byte of the window in the input.
    pub offset: usize,
    /// Number of bytes in the window (`window`, or less for short input).
    pub len: usize,
    /// Shannon entropy of the window in bits per byte.
    pub entropy: EntropyBits,
}

impl WindowEntropy {
    /// An all-zero placeholder, convenient for initialising output arrays.
    pub const EMPTY: Self = Self {
        offset: 0,
        len: 0,
        entropy: EntropyBits::ZERO,
    };

    /// Offset one past the last byte of the window (saturating).
    #[must_use]
    pub const fn end(&self) -> usize {
        self.offset.saturating_add(self.len)
    }
}

/// Result of [`entropy_profile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProfileSummary {
    /// Entries written to the output slice.
    pub written: usize,
    /// Windows the input contains under the configuration.
    pub total_windows: usize,
}

impl ProfileSummary {
    /// `true` when the output slice was too small for every window.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.written < self.total_windows
    }
}

/// Number of windows [`entropy_profile`] produces for `data_len` bytes.
///
/// Windows start at `0, step, 2 * step, ...` while they fit entirely. If the
/// last such window ends before the data does, one more window aligned to the
/// end (`data_len - window`) is added so the tail is covered. Input shorter
/// than one window gives a single window over all of it; empty input gives 0.
#[must_use]
pub const fn total_windows(data_len: usize, config: WindowConfig) -> usize {
    if data_len == 0 {
        return 0;
    }
    if data_len < config.window {
        return 1;
    }
    let full = (data_len - config.window) / config.step + 1;
    // (full - 1) * step <= data_len - window, so no overflow.
    let last_end = (full - 1) * config.step + config.window;
    if last_end < data_len {
        full.saturating_add(1)
    } else {
        full
    }
}

fn window_slice(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(len)?)
}

fn entropy_of(h: &ByteHistogram) -> EntropyBits {
    h.shannon_entropy().unwrap_or(EntropyBits::ZERO)
}

/// Computes the Shannon entropy of sliding windows of `data` into `out`.
///
/// Window placement follows [`total_windows`]. At most `out.len()` windows are
/// computed (in order); [`ProfileSummary::is_truncated`] reports whether more
/// exist. When `step < window`, the histogram is updated incrementally
/// (remove `step` bytes, add `step` bytes); otherwise it is rebuilt.
///
/// Work: O(bytes covered by written windows) histogram updates plus 256
/// logarithms per written window. Stack: one [`ByteHistogram`] (~2 KiB).
///
/// Window entropies are empirical and biased low for small windows (a 256-byte
/// window of random data typically scores ~7.2 bits); choose thresholds for
/// [`classify_regions`] accordingly.
pub fn entropy_profile(data: &[u8], config: WindowConfig, out: &mut [WindowEntropy]) -> ProfileSummary {
    let total = total_windows(data.len(), config);
    let mut summary = ProfileSummary {
        written: 0,
        total_windows: total,
    };
    if total == 0 || out.is_empty() {
        return summary;
    }
    let mut hist = ByteHistogram::new();

    if data.len() < config.window {
        hist.update(data);
        if let Some(slot) = out.first_mut() {
            *slot = WindowEntropy {
                offset: 0,
                len: data.len(),
                entropy: entropy_of(&hist),
            };
            summary.written = 1;
        }
        return summary;
    }

    let full = (data.len() - config.window) / config.step + 1;
    let mut prev: Option<usize> = None;
    for (i, slot) in out.iter_mut().take(full).enumerate() {
        // i < full, so i * step <= data.len() - window.
        let offset = i.saturating_mul(config.step);
        let incremental = match prev {
            Some(p) if config.step < config.window => {
                let leaving = window_slice(data, p, config.step);
                let entering = window_slice(data, p.saturating_add(config.window), config.step);
                match (leaving, entering) {
                    (Some(leaving), Some(entering)) => {
                        for &b in leaving {
                            hist.remove(b);
                        }
                        hist.update(entering);
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        };
        if !incremental {
            let Some(w) = window_slice(data, offset, config.window) else {
                break;
            };
            hist.reset();
            hist.update(w);
        }
        prev = Some(offset);
        *slot = WindowEntropy {
            offset,
            len: config.window,
            entropy: entropy_of(&hist),
        };
        summary.written += 1;
    }

    // Tail window aligned to the end of the data.
    if total > full && summary.written == full {
        let offset = data.len() - config.window;
        if let (Some(slot), Some(w)) = (out.get_mut(full), window_slice(data, offset, config.window)) {
            hist.reset();
            hist.update(w);
            *slot = WindowEntropy {
                offset,
                len: config.window,
                entropy: entropy_of(&hist),
            };
            summary.written += 1;
        }
    }
    summary
}

/// Coarse entropy class of a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum EntropyClass {
    /// Below the low threshold (e.g. erased flash, padding, sparse tables).
    #[default]
    Low,
    /// Between the thresholds (e.g. code, text, structured data).
    Medium,
    /// At or above the high threshold (e.g. compressed or encrypted-looking
    /// data). A *statistical hint only*: it does not prove encryption.
    High,
}

/// Thresholds for [`EntropyClass`]: `Low` when `entropy < low_below`, `High`
/// when `entropy >= high_at_or_above`, otherwise `Medium`.
///
/// No default is provided on purpose: suitable values depend on the window
/// size (small windows score lower). As an illustration only, for 1 KiB
/// windows `low_below = 2.0` and `high_at_or_above = 7.5` bits are common
/// starting points for firmware triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClassThresholds {
    low_below: EntropyBits,
    high_at_or_above: EntropyBits,
}

impl ClassThresholds {
    /// Creates thresholds.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidThresholds`] when `low_below > high_at_or_above`.
    pub fn new(low_below: EntropyBits, high_at_or_above: EntropyBits) -> Result<Self, Error> {
        if low_below > high_at_or_above {
            return Err(Error::InvalidThresholds);
        }
        Ok(Self {
            low_below,
            high_at_or_above,
        })
    }

    /// Classifies one entropy value.
    #[must_use]
    pub fn classify(&self, entropy: EntropyBits) -> EntropyClass {
        if entropy >= self.high_at_or_above {
            EntropyClass::High
        } else if entropy < self.low_below {
            EntropyClass::Low
        } else {
            EntropyClass::Medium
        }
    }
}

/// A run of consecutive windows with the same [`EntropyClass`].
///
/// `start..end` spans from the first window's offset to the furthest window
/// end. With overlapping windows (`step < window`) adjacent regions of
/// different classes can overlap by up to `window - step` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub struct Region {
    /// First byte offset covered.
    pub start: usize,
    /// One past the last byte offset covered.
    pub end: usize,
    /// Class shared by every window in the run.
    pub class: EntropyClass,
    /// Smallest window entropy in the run.
    pub min: EntropyBits,
    /// Largest window entropy in the run.
    pub max: EntropyBits,
    /// Number of windows merged into the run.
    pub windows: usize,
}

impl Region {
    /// An all-zero placeholder, convenient for initialising output arrays.
    pub const EMPTY: Self = Self {
        start: 0,
        end: 0,
        class: EntropyClass::Low,
        min: EntropyBits::ZERO,
        max: EntropyBits::ZERO,
        windows: 0,
    };

    fn from_window(w: &WindowEntropy, class: EntropyClass) -> Self {
        Self {
            start: w.offset,
            end: w.end(),
            class,
            min: w.entropy,
            max: w.entropy,
            windows: 1,
        }
    }
}

/// Result of [`classify_regions`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegionSummary {
    /// Regions written to the output slice.
    pub written: usize,
    /// Regions found in total (may exceed `written`).
    pub total_regions: usize,
}

impl RegionSummary {
    /// `true` when the output slice was too small for every region.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.written < self.total_regions
    }
}

/// Merges consecutive windows (as produced by [`entropy_profile`], in offset
/// order) into runs of equal [`EntropyClass`], writing at most `out.len()`
/// regions. Work is O(`windows.len()`).
pub fn classify_regions(
    windows: &[WindowEntropy],
    thresholds: ClassThresholds,
    out: &mut [Region],
) -> RegionSummary {
    let mut summary = RegionSummary {
        written: 0,
        total_regions: 0,
    };
    let mut current: Option<Region> = None;
    for w in windows {
        let class = thresholds.classify(w.entropy);
        if let Some(r) = current.as_mut() {
            if r.class == class {
                r.end = r.end.max(w.end());
                r.min = r.min.min(w.entropy);
                r.max = r.max.max(w.entropy);
                r.windows = r.windows.saturating_add(1);
                continue;
            }
        }
        if let Some(done) = current.take() {
            emit(done, out, &mut summary);
        }
        current = Some(Region::from_window(w, class));
    }
    if let Some(done) = current {
        emit(done, out, &mut summary);
    }
    summary
}

fn emit(region: Region, out: &mut [Region], summary: &mut RegionSummary) {
    if let Some(slot) = out.get_mut(summary.written) {
        *slot = region;
        summary.written += 1;
    }
    summary.total_regions = summary.total_regions.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(window: usize, step: usize) -> WindowConfig {
        WindowConfig::new(window, step).unwrap()
    }

    #[test]
    fn zero_window_or_step_rejected() {
        assert_eq!(WindowConfig::new(0, 1), Err(Error::InvalidWindow));
        assert_eq!(WindowConfig::new(1, 0), Err(Error::InvalidWindow));
    }

    #[test]
    fn window_counts() {
        assert_eq!(total_windows(0, cfg(4, 4)), 0);
        assert_eq!(total_windows(3, cfg(4, 4)), 1);
        assert_eq!(total_windows(4, cfg(4, 4)), 1);
        assert_eq!(total_windows(8, cfg(4, 4)), 2);
        // full windows at 0 and 4, tail window at 5 covers byte 8.
        assert_eq!(total_windows(9, cfg(4, 4)), 3);
        // step 2: windows at 0, 2, 4 (end 8) -> exact fit.
        assert_eq!(total_windows(8, cfg(4, 2)), 3);
        // step larger than window: windows at 0 and 10, tail window at 16..20
        // (gaps between windows are expected when step > window).
        assert_eq!(total_windows(20, cfg(4, 10)), 3);
    }

    #[test]
    fn short_input_single_window() {
        let mut out = [WindowEntropy::EMPTY; 4];
        let s = entropy_profile(&[1, 2], cfg(16, 8), &mut out);
        assert_eq!(s, ProfileSummary { written: 1, total_windows: 1 });
        assert_eq!(out[0].offset, 0);
        assert_eq!(out[0].len, 2);
        assert_eq!(out[0].entropy, EntropyBits::from_q16(1 << 16));
    }

    #[test]
    fn empty_input_and_empty_output() {
        let mut out = [WindowEntropy::EMPTY; 2];
        let s = entropy_profile(&[], cfg(4, 4), &mut out);
        assert_eq!(s.written, 0);
        assert_eq!(s.total_windows, 0);
        let s = entropy_profile(&[1, 2, 3, 4], cfg(4, 4), &mut []);
        assert_eq!(s.written, 0);
        assert!(s.is_truncated());
    }

    #[test]
    fn incremental_matches_from_scratch() {
        let mut data = [0u8; 300];
        for (i, b) in data.iter_mut().enumerate() {
            // Low-entropy first half, varied second half.
            *b = if i < 150 { 0 } else { (i * 37 % 251) as u8 };
        }
        let c = cfg(64, 16);
        let mut out = [WindowEntropy::EMPTY; 32];
        let s = entropy_profile(&data, c, &mut out);
        assert_eq!(s.total_windows, total_windows(data.len(), c));
        assert!(!s.is_truncated());
        for w in &out[..s.written] {
            let expected = crate::shannon_entropy(&data[w.offset..w.end()]).unwrap();
            assert_eq!(w.entropy, expected, "window at {}", w.offset);
            assert_eq!(w.len, 64);
        }
        // Last window ends exactly at the data end (tail-aligned).
        assert_eq!(out[s.written - 1].end(), data.len());
    }

    #[test]
    fn truncated_output_reported() {
        let data = [0u8; 100];
        let mut out = [WindowEntropy::EMPTY; 3];
        let s = entropy_profile(&data, cfg(10, 10), &mut out);
        assert_eq!(s.total_windows, 10);
        assert_eq!(s.written, 3);
        assert!(s.is_truncated());
        assert_eq!(out[2].offset, 20);
    }

    #[test]
    fn thresholds_validation_and_classes() {
        let lo = EntropyBits::from_milli_bits(2_000);
        let hi = EntropyBits::from_milli_bits(7_500);
        assert_eq!(ClassThresholds::new(hi, lo), Err(Error::InvalidThresholds));
        let t = ClassThresholds::new(lo, hi).unwrap();
        assert_eq!(t.classify(EntropyBits::ZERO), EntropyClass::Low);
        assert_eq!(t.classify(lo), EntropyClass::Medium);
        assert_eq!(t.classify(hi), EntropyClass::High);
        assert_eq!(t.classify(EntropyBits::MAX_PER_BYTE), EntropyClass::High);
        // Equal thresholds are allowed: nothing is Medium.
        let eq = ClassThresholds::new(lo, lo).unwrap();
        assert_eq!(eq.classify(lo), EntropyClass::High);
    }

    #[test]
    fn regions_merge_runs() {
        let e = |milli| EntropyBits::from_milli_bits(milli);
        let mk = |offset, milli| WindowEntropy { offset, len: 10, entropy: e(milli) };
        let windows = [mk(0, 0), mk(10, 500), mk(20, 5_000), mk(30, 7_900), mk(40, 7_800)];
        let t = ClassThresholds::new(e(1_000), e(7_500)).unwrap();
        let mut out = [Region::EMPTY; 4];
        let s = classify_regions(&windows, t, &mut out);
        assert_eq!(s, RegionSummary { written: 3, total_regions: 3 });
        assert_eq!((out[0].start, out[0].end, out[0].class, out[0].windows), (0, 20, EntropyClass::Low, 2));
        assert_eq!((out[1].start, out[1].end, out[1].class), (20, 30, EntropyClass::Medium));
        assert_eq!((out[2].start, out[2].end, out[2].class), (30, 50, EntropyClass::High));
        assert_eq!(out[2].min, e(7_800));
        assert_eq!(out[2].max, e(7_900));

        let mut small = [Region::EMPTY; 1];
        let s = classify_regions(&windows, t, &mut small);
        assert_eq!(s, RegionSummary { written: 1, total_regions: 3 });
        assert!(s.is_truncated());
    }

    #[test]
    fn regions_of_no_windows() {
        let t = ClassThresholds::new(EntropyBits::ZERO, EntropyBits::MAX_PER_BYTE).unwrap();
        let s = classify_regions(&[], t, &mut []);
        assert_eq!(s, RegionSummary { written: 0, total_regions: 0 });
    }
}
