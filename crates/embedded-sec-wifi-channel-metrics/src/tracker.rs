//! Fixed-capacity per-channel metrics table and channel ranking.

use core::cmp::Ordering;

use crate::channel::Channel;
use crate::histogram::{Histogram, HistogramEdges};
use crate::observation::Observation;
use crate::overlap::overlap_weight_permille;
use crate::stats::LevelStats;
use crate::window::{WindowCounter, WINDOW_BUCKETS};
use crate::Error;

/// Maximum number of candidate channels examined by
/// [`ChannelMetrics::busiest`] and [`ChannelMetrics::quietest`]; further items
/// of the candidate iterator are ignored.
pub const MAX_CANDIDATES: usize = 256;

/// Statistics tracked for one channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelEntry<const B: usize> {
    channel: Channel,
    rssi: LevelStats,
    noise: LevelStats,
    snr: LevelStats,
    histogram: Histogram<B>,
    window: WindowCounter,
    first_seen_ms: u64,
    last_seen_ms: u64,
}

impl<const B: usize> ChannelEntry<B> {
    fn new(channel: Channel, timestamp_ms: u64) -> Self {
        Self {
            channel,
            rssi: LevelStats::new(),
            noise: LevelStats::new(),
            snr: LevelStats::new(),
            histogram: Histogram::new(),
            window: WindowCounter::new(),
            first_seen_ms: timestamp_ms,
            last_seen_ms: timestamp_ms,
        }
    }

    fn apply(&mut self, obs: &Observation, edges: &HistogramEdges<B>, bucket_ms: u64) {
        let t = obs.timestamp_ms();
        self.first_seen_ms = self.first_seen_ms.min(t);
        self.last_seen_ms = self.last_seen_ms.max(t);
        self.rssi.push(i16::from(obs.rssi_dbm()));
        if let Some(noise) = obs.noise_floor_dbm() {
            self.noise.push(i16::from(noise));
        }
        if let Some(snr) = obs.snr_db() {
            self.snr.push(snr);
        }
        self.histogram.record(edges, obs.rssi_dbm());
        self.window.record(t, bucket_ms);
    }

    /// The channel these statistics describe.
    #[must_use]
    pub const fn channel(&self) -> Channel {
        self.channel
    }

    /// Number of observations recorded (saturates at `u32::MAX`).
    #[must_use]
    pub const fn observations(&self) -> u32 {
        self.rssi.count()
    }

    /// RSSI statistics in dBm.
    #[must_use]
    pub const fn rssi(&self) -> &LevelStats {
        &self.rssi
    }

    /// Noise-floor statistics in dBm (only observations that carried one).
    #[must_use]
    pub const fn noise_floor(&self) -> &LevelStats {
        &self.noise
    }

    /// SNR statistics in dB (only observations that carried a noise floor).
    #[must_use]
    pub const fn snr(&self) -> &LevelStats {
        &self.snr
    }

    /// RSSI histogram.
    #[must_use]
    pub const fn histogram(&self) -> &Histogram<B> {
        &self.histogram
    }

    /// Smallest observation timestamp seen on this channel.
    #[must_use]
    pub const fn first_seen_ms(&self) -> u64 {
        self.first_seen_ms
    }

    /// Largest observation timestamp seen on this channel.
    #[must_use]
    pub const fn last_seen_ms(&self) -> u64 {
        self.last_seen_ms
    }
}

/// Criterion used to score channels for [`ChannelMetrics::busiest`],
/// [`ChannelMetrics::quietest`] and [`ChannelMetrics::score`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RankKey {
    /// Observations recorded on exactly this channel (count).
    Observations,
    /// Observations on exactly this channel inside the sliding window ending
    /// at `now_ms` (count).
    WindowedObservations,
    /// Overlap-weighted observations of all tracked channels in the same band
    /// (milli-observations, see [`crate::overlap`]).
    Congestion,
    /// Like [`RankKey::Congestion`] but using windowed counts at `now_ms`.
    WindowedCongestion,
    /// Strongest RSSI seen on exactly this channel, as `max_rssi_dbm + 128`
    /// (0 when the channel has no observation).
    MaxRssi,
}

/// A channel together with its score under a [`RankKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChannelScore {
    /// The scored channel.
    pub channel: Channel,
    /// Score; units depend on the [`RankKey`].
    pub score: u64,
}

/// Fixed-capacity table of per-channel statistics.
///
/// - `N`: maximum number of distinct channels tracked.
/// - `B`: number of RSSI histogram buckets.
///
/// Entries are kept sorted by [`Channel`] (band, then number), so iteration
/// order does not depend on the order observations arrive in.
#[derive(Debug, Clone)]
pub struct ChannelMetrics<const N: usize, const B: usize> {
    edges: HistogramEdges<B>,
    window_ms: u32,
    bucket_ms: u64,
    entries: [Option<ChannelEntry<B>>; N],
    len: usize,
}

impl<const N: usize, const B: usize> ChannelMetrics<N, B> {
    /// Creates an empty table.
    ///
    /// `window_ms` is the sliding-window length used by the windowed counts;
    /// it is split into [`WINDOW_BUCKETS`] buckets of
    /// `ceil(window_ms / WINDOW_BUCKETS)` ms.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidWindow`] if `window_ms == 0`.
    pub fn new(edges: HistogramEdges<B>, window_ms: u32) -> Result<Self, Error> {
        if window_ms == 0 {
            return Err(Error::InvalidWindow);
        }
        // WINDOW_BUCKETS is 8; widening to u64 is lossless.
        let buckets = u64::try_from(WINDOW_BUCKETS).map_err(|_| Error::InvalidWindow)?;
        let bucket_ms = u64::from(window_ms).div_ceil(buckets);
        Ok(Self {
            edges,
            window_ms,
            bucket_ms,
            entries: core::array::from_fn(|_| None),
            len: 0,
        })
    }

    /// Records one observation.
    ///
    /// # Errors
    ///
    /// [`Error::CapacityExhausted`] if the observation is for a channel that is
    /// not yet tracked and all `N` slots are in use. The table is unchanged.
    pub fn record(&mut self, obs: &Observation) -> Result<(), Error> {
        let index = match self.search(obs.channel()) {
            Ok(index) => index,
            Err(index) => {
                self.insert_at(index, ChannelEntry::new(obs.channel(), obs.timestamp_ms()))?;
                index
            }
        };
        if let Some(Some(entry)) = self.entries.get_mut(index) {
            entry.apply(obs, &self.edges, self.bucket_ms);
        }
        Ok(())
    }

    /// Statistics for `channel`, if tracked.
    #[must_use]
    pub fn get(&self, channel: Channel) -> Option<&ChannelEntry<B>> {
        let index = self.search(channel).ok()?;
        self.entries.get(index)?.as_ref()
    }

    /// Tracked channels in ascending [`Channel`] order.
    pub fn iter(&self) -> impl Iterator<Item = &ChannelEntry<B>> + '_ {
        self.live().iter().filter_map(Option::as_ref)
    }

    /// Number of tracked channels.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` when no channel is tracked.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Maximum number of tracked channels (`N`).
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Configured sliding-window length in milliseconds.
    #[must_use]
    pub const fn window_ms(&self) -> u32 {
        self.window_ms
    }

    /// Length of one window bucket in milliseconds.
    #[must_use]
    pub const fn bucket_ms(&self) -> u64 {
        self.bucket_ms
    }

    /// Histogram edges shared by all channels.
    #[must_use]
    pub const fn edges(&self) -> &HistogramEdges<B> {
        &self.edges
    }

    /// Removes all tracked channels, keeping the configuration.
    pub fn clear(&mut self) {
        for slot in &mut self.entries {
            *slot = None;
        }
        self.len = 0;
    }

    /// Observations on exactly `channel` in the sliding window ending at
    /// `now_ms` (0 if the channel is not tracked).
    #[must_use]
    pub fn observations_in_window(&self, channel: Channel, now_ms: u64) -> u32 {
        self.get(channel)
            .map_or(0, |e| e.window.count(now_ms, self.bucket_ms))
    }

    /// Score of `channel` under `key`. `now_ms` is only used by the windowed
    /// keys. Untracked channels score 0 except through overlapping neighbours
    /// for the congestion keys.
    #[must_use]
    pub fn score(&self, channel: Channel, key: RankKey, now_ms: u64) -> u64 {
        match key {
            RankKey::Observations => self
                .get(channel)
                .map_or(0, |e| u64::from(e.observations())),
            RankKey::WindowedObservations => {
                u64::from(self.observations_in_window(channel, now_ms))
            }
            RankKey::Congestion => self.congestion(channel, None),
            RankKey::WindowedCongestion => self.congestion(channel, Some(now_ms)),
            RankKey::MaxRssi => self
                .get(channel)
                .and_then(|e| e.rssi.max())
                .map_or(0, |max| {
                    u64::try_from(i32::from(max).saturating_add(128)).unwrap_or(0)
                }),
        }
    }

    /// Candidate with the highest score; ties go to the smaller channel.
    /// Returns `None` if `candidates` is empty. At most [`MAX_CANDIDATES`]
    /// candidates are examined.
    pub fn busiest<I>(&self, candidates: I, key: RankKey, now_ms: u64) -> Option<ChannelScore>
    where
        I: IntoIterator<Item = Channel>,
    {
        self.select(candidates, key, now_ms, Ordering::Greater)
    }

    /// Candidate with the lowest score; ties go to the smaller channel.
    /// Returns `None` if `candidates` is empty. At most [`MAX_CANDIDATES`]
    /// candidates are examined.
    pub fn quietest<I>(&self, candidates: I, key: RankKey, now_ms: u64) -> Option<ChannelScore>
    where
        I: IntoIterator<Item = Channel>,
    {
        self.select(candidates, key, now_ms, Ordering::Less)
    }

    /// Picks the candidate whose score compares as `prefer` against the
    /// current best; equal scores keep the smaller channel.
    fn select<I>(
        &self,
        candidates: I,
        key: RankKey,
        now_ms: u64,
        prefer: Ordering,
    ) -> Option<ChannelScore>
    where
        I: IntoIterator<Item = Channel>,
    {
        let mut best: Option<ChannelScore> = None;
        for channel in candidates.into_iter().take(MAX_CANDIDATES) {
            let candidate = ChannelScore {
                channel,
                score: self.score(channel, key, now_ms),
            };
            best = Some(match best {
                None => candidate,
                Some(current) => {
                    let by_score = candidate.score.cmp(&current.score);
                    let wins = if by_score == Ordering::Equal {
                        candidate.channel < current.channel
                    } else {
                        by_score == prefer
                    };
                    if wins {
                        candidate
                    } else {
                        current
                    }
                }
            });
        }
        best
    }

    /// Σ weight(channel, t) × count(t) over tracked channels `t`, in
    /// milli-observations (saturating).
    fn congestion(&self, channel: Channel, windowed_at: Option<u64>) -> u64 {
        self.iter().fold(0u64, |total, entry| {
            let weight = u64::from(overlap_weight_permille(channel, entry.channel));
            if weight == 0 {
                return total;
            }
            let count = match windowed_at {
                Some(now_ms) => entry.window.count(now_ms, self.bucket_ms),
                None => entry.observations(),
            };
            total.saturating_add(weight.saturating_mul(u64::from(count)))
        })
    }

    /// The occupied prefix of `entries`.
    fn live(&self) -> &[Option<ChannelEntry<B>>] {
        self.entries.get(..self.len).unwrap_or(&[])
    }

    /// Binary search over the occupied, sorted prefix.
    fn search(&self, channel: Channel) -> Result<usize, usize> {
        self.live().binary_search_by(|slot| match slot {
            Some(entry) => entry.channel.cmp(&channel),
            None => Ordering::Greater,
        })
    }

    /// Inserts `entry` at `index` (`index <= len`), shifting later entries.
    fn insert_at(&mut self, index: usize, entry: ChannelEntry<B>) -> Result<(), Error> {
        if self.len >= N {
            return Err(Error::CapacityExhausted);
        }
        // index <= len < N, so the range is in bounds and non-empty.
        let Some(span) = self.entries.get_mut(index..=self.len) else {
            return Err(Error::CapacityExhausted);
        };
        if let Some(last) = span.last_mut() {
            *last = Some(entry);
        }
        span.rotate_right(1);
        self.len += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::channel::Band;

    fn ch(band: Band, n: u8) -> Channel {
        Channel::new(band, n).unwrap()
    }

    fn g(n: u8) -> Channel {
        ch(Band::Ghz2_4, n)
    }

    fn metrics<const N: usize>() -> ChannelMetrics<N, 3> {
        ChannelMetrics::new(HistogramEdges::new([-90, -75, -60]).unwrap(), 8_000).unwrap()
    }

    fn obs(c: Channel, rssi: i8, t: u64) -> Observation {
        Observation::new(c, rssi, t).unwrap()
    }

    #[test]
    fn zero_window_rejected() {
        let edges = HistogramEdges::new([-80]).unwrap();
        assert_eq!(
            ChannelMetrics::<4, 1>::new(edges, 0).map(|_| ()),
            Err(Error::InvalidWindow)
        );
    }

    #[test]
    fn bucket_length_rounds_up() {
        let edges = HistogramEdges::new([-80]).unwrap();
        assert_eq!(ChannelMetrics::<1, 1>::new(edges, 1).unwrap().bucket_ms(), 1);
        assert_eq!(ChannelMetrics::<1, 1>::new(edges, 8).unwrap().bucket_ms(), 1);
        assert_eq!(ChannelMetrics::<1, 1>::new(edges, 9).unwrap().bucket_ms(), 2);
        assert_eq!(
            ChannelMetrics::<1, 1>::new(edges, u32::MAX).unwrap().bucket_ms(),
            536_870_912
        );
    }

    #[test]
    fn records_statistics_per_channel() {
        let mut m = metrics::<4>();
        m.record(&obs(g(6), -50, 100)).unwrap();
        m.record(&obs(g(6), -51, 50)).unwrap();
        m.record(&obs(g(1), -80, 75)).unwrap();
        let e6 = m.get(g(6)).unwrap();
        assert_eq!(e6.observations(), 2);
        assert_eq!(e6.rssi().mean_centi(), Some(-5050));
        assert_eq!(e6.first_seen_ms(), 50);
        assert_eq!(e6.last_seen_ms(), 100);
        assert_eq!(e6.histogram().counts(), &[0, 0, 2]);
        // -80 is in [-90, -75): bucket 0.
        assert_eq!(m.get(g(1)).unwrap().histogram().counts(), &[1, 0, 0]);
        assert!(m.get(g(11)).is_none());
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn noise_and_snr_only_from_observations_with_noise() {
        let mut m = metrics::<2>();
        m.record(&obs(g(6), -50, 0)).unwrap();
        m.record(&obs(g(6), -60, 1).with_noise_floor(-90).unwrap())
            .unwrap();
        let e = m.get(g(6)).unwrap();
        assert_eq!(e.rssi().count(), 2);
        assert_eq!(e.noise_floor().count(), 1);
        assert_eq!(e.snr().count(), 1);
        assert_eq!(e.snr().min(), Some(30));
    }

    #[test]
    fn iteration_is_sorted_regardless_of_arrival() {
        let mut m = metrics::<4>();
        for c in [ch(Band::Ghz6, 1), g(11), ch(Band::Ghz5, 36), g(1)] {
            m.record(&obs(c, -70, 0)).unwrap();
        }
        let mut prev: Option<Channel> = None;
        for e in m.iter() {
            if let Some(p) = prev {
                assert!(p < e.channel());
            }
            prev = Some(e.channel());
        }
        assert_eq!(m.iter().count(), 4);
        assert_eq!(m.iter().next().map(ChannelEntry::channel), Some(g(1)));
    }

    #[test]
    fn capacity_exhaustion_leaves_table_unchanged() {
        let mut m = metrics::<2>();
        m.record(&obs(g(1), -70, 0)).unwrap();
        m.record(&obs(g(6), -70, 0)).unwrap();
        assert_eq!(
            m.record(&obs(g(11), -70, 0)),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(m.len(), 2);
        assert!(m.get(g(11)).is_none());
        // Existing channels still accept observations when full.
        assert_eq!(m.record(&obs(g(6), -60, 1)), Ok(()));
        assert_eq!(m.get(g(6)).unwrap().observations(), 2);
    }

    #[test]
    fn zero_capacity_always_exhausted() {
        let mut m = metrics::<0>();
        assert_eq!(m.record(&obs(g(1), -70, 0)), Err(Error::CapacityExhausted));
        assert!(m.is_empty());
        assert_eq!(m.capacity(), 0);
        assert_eq!(m.iter().count(), 0);
    }

    #[test]
    fn clear_resets() {
        let mut m = metrics::<2>();
        m.record(&obs(g(1), -70, 0)).unwrap();
        m.clear();
        assert!(m.is_empty());
        assert!(m.get(g(1)).is_none());
        assert_eq!(m.record(&obs(g(1), -70, 0)), Ok(()));
    }

    #[test]
    fn windowed_counts() {
        // window 8000 ms -> bucket 1000 ms.
        let mut m = metrics::<2>();
        m.record(&obs(g(1), -70, 0)).unwrap();
        m.record(&obs(g(1), -70, 7_500)).unwrap();
        assert_eq!(m.observations_in_window(g(1), 7_999), 2);
        assert_eq!(m.observations_in_window(g(1), 8_000), 1);
        assert_eq!(m.observations_in_window(g(6), 8_000), 0);
    }

    #[test]
    fn congestion_uses_overlap_weights() {
        let mut m = metrics::<4>();
        // 3 observations on 1, 2 on 3, 1 on 6.
        for t in 0..3 {
            m.record(&obs(g(1), -70, t)).unwrap();
        }
        for t in 0..2 {
            m.record(&obs(g(3), -70, t)).unwrap();
        }
        m.record(&obs(g(6), -70, 0)).unwrap();
        // ch1: 3*1000 + 2*600 (Δ2) + 1*0 (Δ5) = 4200.
        assert_eq!(m.score(g(1), RankKey::Congestion, 0), 4200);
        // ch3: 3*600 + 2*1000 + 1*400 (Δ3) = 4200.
        assert_eq!(m.score(g(3), RankKey::Congestion, 0), 4200);
        // ch6: 3*0 + 2*400 + 1*1000 = 1800.
        assert_eq!(m.score(g(6), RankKey::Congestion, 0), 1800);
        // ch11: 1*0 (Δ5) = 0; untracked but scored through neighbours.
        assert_eq!(m.score(g(11), RankKey::Congestion, 0), 0);
        // ch9: Δ3 from 6 -> 1*400.
        assert_eq!(m.score(g(9), RankKey::Congestion, 0), 400);
    }

    #[test]
    fn ranking_and_tie_breaks() {
        let mut m = metrics::<4>();
        for t in 0..3 {
            m.record(&obs(g(1), -70, t)).unwrap();
        }
        for t in 0..2 {
            m.record(&obs(g(3), -70, t)).unwrap();
        }
        m.record(&obs(g(6), -40, 0)).unwrap();
        let trio = [g(1), g(6), g(11)];
        // Congestion: 1 -> 4200 (see above), 6 -> 1800, 11 -> 0.
        assert_eq!(
            m.quietest(trio, RankKey::Congestion, 0),
            Some(ChannelScore {
                channel: g(11),
                score: 0
            })
        );
        assert_eq!(
            m.busiest(trio, RankKey::Congestion, 0),
            Some(ChannelScore {
                channel: g(1),
                score: 4200
            })
        );
        // ch1 and ch3 tie at 4200 -> smaller channel wins for busiest.
        assert_eq!(
            m.busiest([g(3), g(1)], RankKey::Congestion, 0)
                .map(|s| s.channel),
            Some(g(1))
        );
        // Untracked channels tie at 0 -> smaller channel wins for quietest.
        assert_eq!(
            m.quietest([g(13), g(12)], RankKey::Observations, 0)
                .map(|s| s.channel),
            Some(g(12))
        );
        // MaxRssi: -40 + 128 = 88.
        assert_eq!(
            m.busiest(trio, RankKey::MaxRssi, 0),
            Some(ChannelScore {
                channel: g(6),
                score: 88
            })
        );
        assert_eq!(m.busiest(core::iter::empty(), RankKey::MaxRssi, 0), None);
    }

    #[test]
    fn candidate_iterator_is_truncated() {
        let m = metrics::<1>();
        // An endless candidate stream terminates after MAX_CANDIDATES items.
        let endless = core::iter::repeat(g(1));
        assert_eq!(
            m.quietest(endless, RankKey::Observations, 0)
                .map(|s| s.channel),
            Some(g(1))
        );
    }

    #[test]
    fn band_channels_as_candidates() {
        let mut m = metrics::<14>();
        m.record(&obs(g(1), -70, 0)).unwrap();
        let best = m.quietest(Band::Ghz2_4.channels(), RankKey::Congestion, 0);
        // ch1..=5 have non-zero congestion from ch1; ch6 is the first zero.
        assert_eq!(best.map(|s| s.channel), Some(g(6)));
    }
}
