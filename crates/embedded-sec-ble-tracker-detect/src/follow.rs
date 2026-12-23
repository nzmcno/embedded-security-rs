//! Fixed-capacity "is this tracker travelling with me?" rule.
//!
//! Defaults follow published anti-stalking guidance; numbers marked
//! *our choice* are not taken from a source:
//!
//! | Parameter | Default | Source |
//! |---|---|---|
//! | `min_buckets` (K) | 3 | AirGuard "medium" level: seen at three distinct locations (Heinrich et al., PoPETs 2024 §2.4.1) |
//! | `min_span_s` (T) | 3600 s (60 min) | same (followed for ≥ 60 min); AirGuard 2022 §4.1.2 used 30 min |
//! | presets | conservative 5 / 120 min, sensitive 2 / 30 min | PoPETs 2024 §2.4.1 low / high levels |
//! | `counted_states` | separated + not indicated | DULT separated state; PoPETs 2024 Table 1 (Tile: at all times) — inclusion of "not indicated" (Tile, FMDN 0x40, unknown registered layouts) is *our choice* |
//! | `realert_holdoff_s` | 7 h | AirGuard 2022 §4.1.2 check (4) |
//! | `idle_expiry_s` | 2 h | *our choice* (must exceed scan gaps; Android background scans run at most every 15 min, AirGuard 2022 §4.1.1) |
//! | [`MAX_TRACKED_BUCKETS`] | 8 | *our choice* (RAM bound) |
//!
//! Location is a caller-assigned coarse bucket id, never coordinates.
//! PoPETs 2024 §2.4.1 clusters locations with a 150 m radius; a comparable
//! bucket size is suggested (*our choice* to replace AirGuard 2022's 400 m
//! distance check with distinct buckets).
//!
//! # Trackers whose state is not indicated
//!
//! [`SeparationState::NotIndicated`] means the format carries no documented
//! owner-proximity indicator (Tile, Google FMDN frames without UTP (0x40),
//! [`TrackerFormat::UnknownRegistered`] layouts). Under the default
//! [`StateFilter::DEFAULT`] such sightings **count** exactly like separated
//! ones (buckets and span), so these trackers can raise
//! [`FindingKind::CandidateFollowing`]; they never raise
//! [`FindingKind::SeparatedTrackerNearby`] (only unknown layouts raise
//! [`FindingKind::UnknownRegisteredTracker`]). [`StateFilter::SEPARATED_ONLY`]
//! ignores them. Counting does not help when the identity rotates faster
//! than T: FMDN 0x40 frames change EID and address about every 1024 s (at
//! most ~20 min with the recommended randomisation), which is below T in
//! every preset, so a tag that follows the FHN rotation rules forms a new
//! entry per rotation and does not alert until it enters UTP (0x41).
//!
//! # Span across uncounted periods
//!
//! The span is `last counted sighting − first counted sighting` of one
//! entry. Uncounted sightings (near-owner under the default policy) add no
//! bucket and do not move the span endpoints, but they do refresh
//! `last_seen` and therefore keep the entry from idle expiry. Consequently
//! an identity seen separated, then near-owner for hours (sightings at most
//! `idle_expiry_s` apart), then separated again, has a span that covers the
//! whole interval, and the buckets from both separated periods are pooled.
//! This is consistent with PoPETs 2024 §2.4.1, which stores only detection
//! events in a threat state and asks whether the tracker did "follow the
//! user for at least 60 minutes", without stating a continuity requirement;
//! no cited source defines a different rule, so none is applied. In practice
//! DULT accessories rotate address and payload on every near-owner/separated
//! transition (draft-ietf-dult-accessory-protocol-01 §3.5.1, §3.8), and Find
//! My is keyed by address in the short form but by key octets in the full
//! form, so their [`CorrelationKey`] changes across such a period; the
//! pooling affects only formats whose key survives a state change (SmartTag,
//! if its privacy ID is not renewed on the change — not documented either
//! way; caller rules; caller-derived keys).

use core::fmt;

use crate::{
    CorrelationKey, ObserveError, PolicyError, SeparationState, TrackerCandidate, TrackerFormat,
};

/// Maximum number of distinct location buckets remembered per tracked
/// identity (and therefore the largest accepted `min_buckets`).
pub const MAX_TRACKED_BUCKETS: usize = 8;

const SECONDS_PER_MINUTE: u64 = 60;
const SECONDS_PER_HOUR: u64 = 3600;

/// Caller-assigned coarse location bucket identifier (for example the index
/// of a ~150 m cluster or a session-local place counter). Never a
/// coordinate. Only equality is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocationBucket(pub u32);

/// Which [`SeparationState`]s count towards the follow rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StateFilter {
    /// Count [`SeparationState::Separated`] sightings.
    pub separated: bool,
    /// Count [`SeparationState::NearOwner`] sightings.
    pub near_owner: bool,
    /// Count [`SeparationState::NotIndicated`] sightings (formats without a
    /// documented state: Tile, FMDN 0x40 frames, unknown registered
    /// layouts). On by default.
    pub not_indicated: bool,
}

impl StateFilter {
    /// Separated and not-indicated (default).
    pub const DEFAULT: Self = Self {
        separated: true,
        near_owner: false,
        not_indicated: true,
    };

    /// Separated only (strict DULT reading).
    pub const SEPARATED_ONLY: Self = Self {
        separated: true,
        near_owner: false,
        not_indicated: false,
    };

    /// Membership test.
    #[must_use]
    pub const fn contains(self, state: SeparationState) -> bool {
        match state {
            SeparationState::Separated => self.separated,
            SeparationState::NearOwner => self.near_owner,
            SeparationState::NotIndicated => self.not_indicated,
        }
    }

    /// `true` if no state is counted.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        !self.separated && !self.near_owner && !self.not_indicated
    }
}

impl Default for StateFilter {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Follow-rule configuration. Validate with [`FollowPolicy::validate`]
/// (done by [`FollowDetector::new`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FollowPolicy {
    /// K: minimum distinct location buckets (1..=[`MAX_TRACKED_BUCKETS`]).
    pub min_buckets: u8,
    /// T: minimum span in seconds between the first and the latest counted
    /// sighting (inclusive: a span equal to T satisfies the rule). Uncounted
    /// sightings in between neither break nor extend the span; see the
    /// module documentation ("Span across uncounted periods").
    pub min_span_s: u64,
    /// States that count towards buckets and span.
    pub counted_states: StateFilter,
    /// An identity not seen for more than this many seconds is forgotten.
    pub idle_expiry_s: u64,
    /// Minimum seconds between two `CandidateFollowing` findings for the same
    /// identity.
    pub realert_holdoff_s: u64,
}

impl FollowPolicy {
    /// Default idle expiry: 2 h (*our choice*).
    pub const DEFAULT_IDLE_EXPIRY_S: u64 = 2 * SECONDS_PER_HOUR;
    /// Default re-alert hold-off: 7 h (AirGuard 2022 §4.1.2).
    pub const DEFAULT_REALERT_HOLDOFF_S: u64 = 7 * SECONDS_PER_HOUR;

    const fn preset(min_buckets: u8, minutes: u64) -> Self {
        Self {
            min_buckets,
            min_span_s: minutes * SECONDS_PER_MINUTE,
            counted_states: StateFilter::DEFAULT,
            idle_expiry_s: Self::DEFAULT_IDLE_EXPIRY_S,
            realert_holdoff_s: Self::DEFAULT_REALERT_HOLDOFF_S,
        }
    }

    /// K = 3 buckets over T = 60 min (PoPETs 2024 §2.4.1, "medium"). Default.
    #[must_use]
    pub const fn balanced() -> Self {
        Self::preset(3, 60)
    }

    /// K = 5 buckets over T = 120 min (PoPETs 2024 §2.4.1, "low").
    #[must_use]
    pub const fn conservative() -> Self {
        Self::preset(5, 120)
    }

    /// K = 2 buckets over T = 30 min (PoPETs 2024 §2.4.1, "high").
    #[must_use]
    pub const fn sensitive() -> Self {
        Self::preset(2, 30)
    }

    /// Sets K.
    #[must_use]
    pub const fn with_min_buckets(mut self, k: u8) -> Self {
        self.min_buckets = k;
        self
    }

    /// Sets T in seconds.
    #[must_use]
    pub const fn with_min_span_s(mut self, seconds: u64) -> Self {
        self.min_span_s = seconds;
        self
    }

    /// Sets T in minutes (saturating).
    #[must_use]
    pub const fn with_min_span_minutes(mut self, minutes: u64) -> Self {
        self.min_span_s = minutes.saturating_mul(SECONDS_PER_MINUTE);
        self
    }

    /// Sets the counted states.
    #[must_use]
    pub const fn with_counted_states(mut self, states: StateFilter) -> Self {
        self.counted_states = states;
        self
    }

    /// Sets the idle expiry in seconds.
    #[must_use]
    pub const fn with_idle_expiry_s(mut self, seconds: u64) -> Self {
        self.idle_expiry_s = seconds;
        self
    }

    /// Sets the re-alert hold-off in seconds.
    #[must_use]
    pub const fn with_realert_holdoff_s(mut self, seconds: u64) -> Self {
        self.realert_holdoff_s = seconds;
        self
    }

    /// Checks the policy.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] if `min_buckets` is 0 or above
    /// [`MAX_TRACKED_BUCKETS`], `idle_expiry_s` is 0, or no state is counted.
    pub const fn validate(&self) -> Result<(), PolicyError> {
        if self.min_buckets == 0 || self.min_buckets as usize > MAX_TRACKED_BUCKETS {
            return Err(PolicyError::MinBucketsOutOfRange {
                min_buckets: self.min_buckets,
                max: MAX_TRACKED_BUCKETS as u8,
            });
        }
        if self.idle_expiry_s == 0 {
            return Err(PolicyError::ZeroIdleExpiry);
        }
        if self.counted_states.is_empty() {
            return Err(PolicyError::NoCountedStates);
        }
        Ok(())
    }
}

impl Default for FollowPolicy {
    fn default() -> Self {
        Self::balanced()
    }
}

/// One observation of a classified tracker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Sighting {
    /// Caller-supplied time in seconds (any monotonic epoch).
    pub time_s: u64,
    /// Caller-assigned coarse location bucket.
    pub bucket: LocationBucket,
    /// Rotation-aware salted key ([`CorrelationKey::derive`]).
    pub key: CorrelationKey,
    /// Classified format.
    pub format: TrackerFormat,
    /// Classified state.
    pub state: SeparationState,
}

impl Sighting {
    /// Creates a sighting from explicit parts.
    #[must_use]
    pub const fn new(
        time_s: u64,
        bucket: LocationBucket,
        key: CorrelationKey,
        format: TrackerFormat,
        state: SeparationState,
    ) -> Self {
        Self {
            time_s,
            bucket,
            key,
            format,
            state,
        }
    }

    /// Creates a sighting from a classified candidate (format and state are
    /// copied; no payload octets are retained).
    #[must_use]
    pub const fn from_candidate(
        time_s: u64,
        bucket: LocationBucket,
        key: CorrelationKey,
        candidate: &TrackerCandidate<'_>,
    ) -> Self {
        Self::new(time_s, bucket, key, candidate.format(), candidate.state())
    }
}

/// Finding category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The follow rule is satisfied: an unknown tracker appears to travel
    /// with the user. [`Severity::Warning`].
    CandidateFollowing,
    /// First sighting of a tracker identity whose format indicates it is
    /// separated from its owner. [`Severity::Info`].
    SeparatedTrackerNearby,
    /// First sighting of a registered tracker marker with an undocumented
    /// layout. [`Severity::Info`].
    UnknownRegisteredTracker,
}

impl FindingKind {
    /// Severity of this kind.
    #[must_use]
    pub const fn severity(self) -> Severity {
        match self {
            Self::CandidateFollowing => Severity::Warning,
            Self::SeparatedTrackerNearby | Self::UnknownRegisteredTracker => Severity::Info,
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::CandidateFollowing => "unknown tracker appears to be travelling with you",
            Self::SeparatedTrackerNearby => "tracker separated from its owner is nearby",
            Self::UnknownRegisteredTracker => "tracker with an unrecognised layout is nearby",
        })
    }
}

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational.
    Info,
    /// Warrants user attention.
    Warning,
}

/// A finding. Carries no address, payload or location bucket ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding {
    /// Category.
    pub kind: FindingKind,
    /// Severity (= `kind.severity()`).
    pub severity: Severity,
    /// Per-session salted key of the identity.
    pub key: CorrelationKey,
    /// Format of the identity.
    pub format: TrackerFormat,
    /// State at the triggering sighting.
    pub state: SeparationState,
    /// Distinct counted buckets so far (≤ [`MAX_TRACKED_BUCKETS`]).
    pub distinct_buckets: u8,
    /// Seconds between first and latest counted sighting.
    pub span_s: u64,
    /// Sightings of this identity (saturating).
    pub sightings: u32,
    /// Time of the triggering sighting.
    pub time_s: u64,
}

/// Read-only summary of a tracked identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Tracked {
    /// Per-session salted key.
    pub key: CorrelationKey,
    /// Format.
    pub format: TrackerFormat,
    /// State at the latest sighting.
    pub state: SeparationState,
    /// First sighting time.
    pub first_seen_s: u64,
    /// Latest sighting time.
    pub last_seen_s: u64,
    /// Distinct counted buckets.
    pub distinct_buckets: u8,
    /// Seconds between first and latest counted sighting.
    pub span_s: u64,
    /// Sightings (saturating).
    pub sightings: u32,
    /// `true` once a `CandidateFollowing` finding was raised.
    pub alerted: bool,
}

/// Result of [`FollowDetector::observe`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outcome {
    /// The sighting created a new entry.
    pub new_entry: bool,
    /// Creating the entry evicted another one (table full).
    pub evicted: bool,
    /// Entries removed by idle expiry before processing the sighting.
    pub expired: usize,
    /// `SeparatedTrackerNearby` or `UnknownRegisteredTracker` (at most once
    /// per entry).
    pub info: Option<Finding>,
    /// `CandidateFollowing`, subject to the re-alert hold-off.
    pub following: Option<Finding>,
}

#[derive(Clone, Copy)]
struct Entry {
    key: CorrelationKey,
    format: TrackerFormat,
    state: SeparationState,
    first_seen_s: u64,
    last_seen_s: u64,
    first_counted_s: Option<u64>,
    last_counted_s: u64,
    buckets: [LocationBucket; MAX_TRACKED_BUCKETS],
    bucket_count: u8,
    sightings: u32,
    last_alert_s: Option<u64>,
    info_reported: bool,
}

impl Entry {
    const fn new(s: &Sighting) -> Self {
        Self {
            key: s.key,
            format: s.format,
            state: s.state,
            first_seen_s: s.time_s,
            last_seen_s: s.time_s,
            first_counted_s: None,
            last_counted_s: s.time_s,
            buckets: [LocationBucket(0); MAX_TRACKED_BUCKETS],
            bucket_count: 0,
            sightings: 0,
            last_alert_s: None,
            info_reported: false,
        }
    }

    fn span_s(&self) -> u64 {
        match self.first_counted_s {
            Some(first) => self.last_counted_s.saturating_sub(first),
            None => 0,
        }
    }

    fn add_bucket(&mut self, b: LocationBucket) {
        let used = usize::from(self.bucket_count);
        if self
            .buckets
            .get(..used)
            .is_some_and(|seen| seen.contains(&b))
        {
            return;
        }
        if let Some(slot) = self.buckets.get_mut(used) {
            *slot = b;
            self.bucket_count = self.bucket_count.saturating_add(1);
        }
    }

    /// Applies a sighting; returns whether its state was counted.
    fn update(&mut self, s: &Sighting, policy: &FollowPolicy) -> bool {
        self.last_seen_s = s.time_s;
        self.state = s.state;
        self.sightings = self.sightings.saturating_add(1);
        if !policy.counted_states.contains(s.state) {
            return false;
        }
        if self.first_counted_s.is_none() {
            self.first_counted_s = Some(s.time_s);
        }
        self.last_counted_s = s.time_s;
        self.add_bucket(s.bucket);
        true
    }

    fn finding(&self, kind: FindingKind, time_s: u64) -> Finding {
        Finding {
            kind,
            severity: kind.severity(),
            key: self.key,
            format: self.format,
            state: self.state,
            distinct_buckets: self.bucket_count,
            span_s: self.span_s(),
            sightings: self.sightings,
            time_s,
        }
    }

    fn take_info(&mut self, time_s: u64) -> Option<Finding> {
        if self.info_reported {
            return None;
        }
        let kind = if matches!(self.format, TrackerFormat::UnknownRegistered(_)) {
            FindingKind::UnknownRegisteredTracker
        } else if matches!(self.state, SeparationState::Separated) {
            FindingKind::SeparatedTrackerNearby
        } else {
            return None;
        };
        self.info_reported = true;
        Some(self.finding(kind, time_s))
    }

    fn check_following(&mut self, time_s: u64, policy: &FollowPolicy) -> Option<Finding> {
        if self.first_counted_s.is_none() || self.bucket_count < policy.min_buckets {
            return None;
        }
        if self.span_s() < policy.min_span_s {
            return None;
        }
        if let Some(prev) = self.last_alert_s {
            if time_s.saturating_sub(prev) < policy.realert_holdoff_s {
                return None;
            }
        }
        self.last_alert_s = Some(time_s);
        Some(self.finding(FindingKind::CandidateFollowing, time_s))
    }

    fn summary(&self) -> Tracked {
        Tracked {
            key: self.key,
            format: self.format,
            state: self.state,
            first_seen_s: self.first_seen_s,
            last_seen_s: self.last_seen_s,
            distinct_buckets: self.bucket_count,
            span_s: self.span_s(),
            sightings: self.sightings,
            alerted: self.last_alert_s.is_some(),
        }
    }
}

/// Fixed-capacity follow detector holding at most `N` identities.
///
/// RAM (estimate, not measured): `N × size_of::<Option<Entry>>()` ≈
/// `N × 120` octets plus ~64 octets of policy and state.
///
/// Determinism: sightings must arrive in non-decreasing time order; each
/// [`observe`](Self::observe) first expires idle entries
/// (`now − last_seen > idle_expiry_s`), then looks the identity up by
/// (key, format). When the table is full, the victim is the entry with the
/// fewest distinct buckets, then the least recently seen, then the lowest
/// slot index — so a flood of short-lived identities does not displace an
/// identity that has already been seen in several places.
pub struct FollowDetector<const N: usize> {
    policy: FollowPolicy,
    entries: [Option<Entry>; N],
    last_time_s: Option<u64>,
}

impl<const N: usize> FollowDetector<N> {
    /// Creates an empty detector.
    ///
    /// # Errors
    ///
    /// [`PolicyError`] if the policy is invalid.
    pub fn new(policy: FollowPolicy) -> Result<Self, PolicyError> {
        policy.validate()?;
        Ok(Self {
            policy,
            entries: [None; N],
            last_time_s: None,
        })
    }

    /// The policy in use.
    #[must_use]
    pub const fn policy(&self) -> &FollowPolicy {
        &self.policy
    }

    /// Capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Number of tracked identities.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    /// `true` if nothing is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.iter().all(Option::is_none)
    }

    /// Forgets everything (for example at the end of a session, together
    /// with discarding the salt).
    pub fn clear(&mut self) {
        self.entries = [None; N];
        self.last_time_s = None;
    }

    /// Summary of the identity with `key`, if tracked.
    #[must_use]
    pub fn get(&self, key: CorrelationKey) -> Option<Tracked> {
        self.entries
            .iter()
            .flatten()
            .find(|e| e.key == key)
            .map(Entry::summary)
    }

    /// Summaries of all tracked identities in slot order.
    pub fn tracked(&self) -> impl Iterator<Item = Tracked> + '_ {
        self.entries.iter().flatten().map(Entry::summary)
    }

    /// Removes identities not seen for more than `idle_expiry_s` before
    /// `now_s`. Returns the number removed.
    pub fn expire(&mut self, now_s: u64) -> usize {
        let max_idle = self.policy.idle_expiry_s;
        let mut removed = 0usize;
        for slot in &mut self.entries {
            let stale = slot
                .as_ref()
                .is_some_and(|e| now_s.saturating_sub(e.last_seen_s) > max_idle);
            if stale {
                *slot = None;
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    fn position(&self, key: CorrelationKey, format: TrackerFormat) -> Option<usize> {
        self.entries
            .iter()
            .position(|slot| matches!(slot, Some(e) if e.key == key && e.format == format))
    }

    fn free_slot(&self) -> Option<usize> {
        self.entries.iter().position(Option::is_none)
    }

    fn victim(&self) -> Option<usize> {
        let mut best: Option<(u8, u64, usize)> = None;
        for (i, slot) in self.entries.iter().enumerate() {
            let Some(e) = slot else { continue };
            let cand = (e.bucket_count, e.last_seen_s, i);
            let better = match best {
                None => true,
                Some(b) => cand < b,
            };
            if better {
                best = Some(cand);
            }
        }
        best.map(|(_, _, i)| i)
    }

    /// Processes one sighting.
    ///
    /// # Errors
    ///
    /// [`ObserveError::NoCapacity`] if `N == 0`;
    /// [`ObserveError::TimeRegression`] if `sighting.time_s` is older than
    /// the newest accepted sighting (the detector state is unchanged).
    pub fn observe(&mut self, sighting: &Sighting) -> Result<Outcome, ObserveError> {
        if N == 0 {
            return Err(ObserveError::NoCapacity);
        }
        if let Some(last) = self.last_time_s {
            if sighting.time_s < last {
                return Err(ObserveError::TimeRegression {
                    last_s: last,
                    got_s: sighting.time_s,
                });
            }
        }
        self.last_time_s = Some(sighting.time_s);
        let expired = self.expire(sighting.time_s);

        let mut new_entry = false;
        let mut evicted = false;
        let idx = match self.position(sighting.key, sighting.format) {
            Some(i) => i,
            None => {
                new_entry = true;
                match self.free_slot() {
                    Some(i) => i,
                    None => {
                        evicted = true;
                        self.victim().ok_or(ObserveError::NoCapacity)?
                    }
                }
            }
        };

        let policy = self.policy;
        let slot = self.entries.get_mut(idx).ok_or(ObserveError::NoCapacity)?;
        if new_entry {
            *slot = Some(Entry::new(sighting));
        }
        let entry = slot.as_mut().ok_or(ObserveError::NoCapacity)?;
        let counted = entry.update(sighting, &policy);
        let info = entry.take_info(sighting.time_s);
        let following = if counted {
            entry.check_following(sighting.time_s, &policy)
        } else {
            None
        };
        Ok(Outcome {
            new_entry,
            evicted,
            expired,
            info,
            following,
        })
    }
}

impl<const N: usize> fmt::Debug for FollowDetector<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FollowDetector")
            .field("capacity", &N)
            .field("len", &self.len())
            .field("policy", &self.policy)
            .field("last_time_s", &self.last_time_s)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sighting(t: u64, bucket: u32, key: u32, state: SeparationState) -> Sighting {
        Sighting::new(
            t,
            LocationBucket(bucket),
            CorrelationKey::from_raw(key),
            TrackerFormat::AppleFindMy,
            state,
        )
    }

    #[test]
    fn presets_match_cited_values() {
        let b = FollowPolicy::balanced();
        assert_eq!((b.min_buckets, b.min_span_s), (3, 3600));
        let c = FollowPolicy::conservative();
        assert_eq!((c.min_buckets, c.min_span_s), (5, 7200));
        let s = FollowPolicy::sensitive();
        assert_eq!((s.min_buckets, s.min_span_s), (2, 1800));
        assert_eq!(FollowPolicy::default(), b);
        assert_eq!(b.realert_holdoff_s, 7 * 3600);
        assert_eq!(b.idle_expiry_s, 2 * 3600);
        assert_eq!(b.counted_states, StateFilter::DEFAULT);
    }

    #[test]
    fn policy_validation() {
        let p = FollowPolicy::balanced();
        assert_eq!(p.validate(), Ok(()));
        assert_eq!(
            p.with_min_buckets(0).validate(),
            Err(PolicyError::MinBucketsOutOfRange {
                min_buckets: 0,
                max: 8
            })
        );
        assert_eq!(p.with_min_buckets(8).validate(), Ok(()));
        assert_eq!(
            p.with_min_buckets(9).validate(),
            Err(PolicyError::MinBucketsOutOfRange {
                min_buckets: 9,
                max: 8
            })
        );
        assert_eq!(
            p.with_idle_expiry_s(0).validate(),
            Err(PolicyError::ZeroIdleExpiry)
        );
        let none = StateFilter {
            separated: false,
            near_owner: false,
            not_indicated: false,
        };
        assert_eq!(
            p.with_counted_states(none).validate(),
            Err(PolicyError::NoCountedStates)
        );
        assert!(FollowDetector::<4>::new(p.with_min_buckets(0)).is_err());
        assert_eq!(p.with_min_span_minutes(u64::MAX).min_span_s, u64::MAX);
    }

    #[test]
    fn state_filter() {
        let d = StateFilter::DEFAULT;
        assert!(d.contains(SeparationState::Separated));
        assert!(d.contains(SeparationState::NotIndicated));
        assert!(!d.contains(SeparationState::NearOwner));
        let s = StateFilter::SEPARATED_ONLY;
        assert!(!s.contains(SeparationState::NotIndicated));
        assert!(!s.is_empty());
        assert_eq!(StateFilter::default(), d);
    }

    #[test]
    fn buckets_are_distinct_and_bounded() {
        let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
        for (i, b) in [1u32, 1, 2, 2, 3, 4, 5, 6, 7, 8, 9, 10].iter().enumerate() {
            let t = u64::try_from(i).unwrap();
            det.observe(&sighting(t, *b, 1, SeparationState::Separated))
                .unwrap();
        }
        let tr = det.get(CorrelationKey::from_raw(1)).unwrap();
        assert_eq!(usize::from(tr.distinct_buckets), MAX_TRACKED_BUCKETS);
        assert_eq!(tr.sightings, 12);
    }

    #[test]
    fn near_owner_sightings_are_not_counted() {
        let p = FollowPolicy::balanced()
            .with_min_buckets(1)
            .with_min_span_s(0);
        let mut det = FollowDetector::<2>::new(p).unwrap();
        let o = det
            .observe(&sighting(0, 1, 1, SeparationState::NearOwner))
            .unwrap();
        assert!(o.new_entry);
        assert!(o.info.is_none());
        assert!(o.following.is_none());
        let tr = det.get(CorrelationKey::from_raw(1)).unwrap();
        assert_eq!(tr.distinct_buckets, 0);
        // The same identity later separated: info and (K=1, T=0) following.
        let o = det
            .observe(&sighting(1, 1, 1, SeparationState::Separated))
            .unwrap();
        assert!(!o.new_entry);
        assert_eq!(o.info.unwrap().kind, FindingKind::SeparatedTrackerNearby);
        assert_eq!(o.following.unwrap().kind, FindingKind::CandidateFollowing);
    }

    #[test]
    fn same_key_different_format_is_different_entry() {
        let mut det = FollowDetector::<4>::new(FollowPolicy::balanced()).unwrap();
        det.observe(&sighting(0, 1, 9, SeparationState::Separated))
            .unwrap();
        let other = Sighting::new(
            1,
            LocationBucket(1),
            CorrelationKey::from_raw(9),
            TrackerFormat::Tile,
            SeparationState::NotIndicated,
        );
        let o = det.observe(&other).unwrap();
        assert!(o.new_entry);
        assert_eq!(det.len(), 2);
    }

    #[test]
    fn debug_has_no_entry_contents() {
        let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
        det.observe(&sighting(5, 0xDEAD_BEEF, 1, SeparationState::Separated))
            .unwrap();
        let s = std::format!("{det:?}");
        assert!(s.contains("len: 1"));
        assert!(!s.contains("3735928559")); // 0xDEADBEEF bucket id
        assert!(!s.to_lowercase().contains("deadbeef"));
    }

    #[test]
    fn severity_mapping_and_display() {
        assert_eq!(
            FindingKind::CandidateFollowing.severity(),
            Severity::Warning
        );
        assert_eq!(
            FindingKind::SeparatedTrackerNearby.severity(),
            Severity::Info
        );
        assert_eq!(
            FindingKind::UnknownRegisteredTracker.severity(),
            Severity::Info
        );
        assert!(Severity::Warning > Severity::Info);
        assert!(!std::format!("{}", FindingKind::CandidateFollowing).is_empty());
    }
}
