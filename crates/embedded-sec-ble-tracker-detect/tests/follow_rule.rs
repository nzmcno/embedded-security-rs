//! Follow-rule boundaries, rotation handling, expiry, eviction and salt
//! independence through the public API. All inputs synthetic.

use embedded_sec_ble_tracker_detect::{
    classify, CorrelationKey, FindingKind, FollowDetector, FollowPolicy, LocationBucket,
    ObserveError, SeparationState, SessionSalt, Severity, Sighting, StateFilter, TrackerFormat,
};

const MIN: u64 = 60;
const HOUR: u64 = 3600;

fn sep(t: u64, bucket: u32, key: u32) -> Sighting {
    Sighting::new(
        t,
        LocationBucket(bucket),
        CorrelationKey::from_raw(key),
        TrackerFormat::AppleFindMy,
        SeparationState::Separated,
    )
}

fn with_state(t: u64, bucket: u32, key: u32, format: TrackerFormat, state: SeparationState) -> Sighting {
    Sighting::new(t, LocationBucket(bucket), CorrelationKey::from_raw(key), format, state)
}

// ------------------------------------------------------ rule boundaries ----

#[test]
fn k_minus_one_buckets_never_alert_k_buckets_do() {
    // T = 0 so only K matters.
    let policy = FollowPolicy::balanced().with_min_span_s(0);
    let mut det = FollowDetector::<8>::new(policy).unwrap();
    // K-1 = 2 distinct buckets, many sightings, long span.
    for i in 0..20u64 {
        let o = det.observe(&sep(i * 5 * MIN, 1 + (i % 2) as u32, 7)).unwrap();
        assert!(o.following.is_none(), "i = {i}");
    }
    // The K-th distinct bucket triggers.
    let o = det.observe(&sep(100 * MIN, 3, 7)).unwrap();
    let f = o.following.unwrap();
    assert_eq!(f.kind, FindingKind::CandidateFollowing);
    assert_eq!(f.severity, Severity::Warning);
    assert_eq!(f.distinct_buckets, 3);
    assert_eq!(f.sightings, 21);
}

#[test]
fn t_minus_one_minute_and_second_never_alert_t_does() {
    // K = 1 so only T matters. T = 60 min.
    let policy = FollowPolicy::balanced().with_min_buckets(1);
    let mut det = FollowDetector::<4>::new(policy).unwrap();
    assert!(det.observe(&sep(0, 1, 1)).unwrap().following.is_none());
    // T - 1 minute.
    assert!(det.observe(&sep(59 * MIN, 1, 1)).unwrap().following.is_none());
    // T - 1 second.
    assert!(det.observe(&sep(HOUR - 1, 1, 1)).unwrap().following.is_none());
    // Exactly T: inclusive.
    let f = det.observe(&sep(HOUR, 1, 1)).unwrap().following.unwrap();
    assert_eq!(f.span_s, HOUR);
}

#[test]
fn default_policy_needs_both_k_and_t() {
    let mut det = FollowDetector::<4>::new(FollowPolicy::balanced()).unwrap();
    assert!(det.observe(&sep(0, 1, 1)).unwrap().following.is_none());
    assert!(det.observe(&sep(20 * MIN, 2, 1)).unwrap().following.is_none());
    // K reached but span 59 min.
    assert!(det.observe(&sep(59 * MIN, 3, 1)).unwrap().following.is_none());
    // Span reached in an already-seen bucket.
    let f = det.observe(&sep(60 * MIN, 3, 1)).unwrap().following.unwrap();
    assert_eq!((f.distinct_buckets, f.span_s), (3, HOUR));
    assert_eq!(f.key, CorrelationKey::from_raw(1));
    assert_eq!(f.format, TrackerFormat::AppleFindMy);
    assert!(det.get(CorrelationKey::from_raw(1)).unwrap().alerted);
}

#[test]
fn sensitive_and_conservative_presets() {
    let mut s = FollowDetector::<4>::new(FollowPolicy::sensitive()).unwrap();
    s.observe(&sep(0, 1, 1)).unwrap();
    assert!(s.observe(&sep(30 * MIN, 2, 1)).unwrap().following.is_some());

    let mut c = FollowDetector::<4>::new(FollowPolicy::conservative()).unwrap();
    for (i, t) in [0u64, 30, 60, 90].iter().enumerate() {
        let b = u32::try_from(i).unwrap() + 1;
        assert!(c.observe(&sep(t * MIN, b, 1)).unwrap().following.is_none());
    }
    // 5 buckets but 119 min.
    assert!(c.observe(&sep(119 * MIN, 5, 1)).unwrap().following.is_none());
    assert!(c.observe(&sep(120 * MIN, 5, 1)).unwrap().following.is_some());
}

#[test]
fn realert_holdoff_boundary() {
    let policy = FollowPolicy::balanced().with_min_buckets(1).with_min_span_s(0);
    let hold = policy.realert_holdoff_s;
    let mut det = FollowDetector::<2>::new(policy).unwrap();
    assert!(det.observe(&sep(0, 1, 1)).unwrap().following.is_some());
    // Keep the entry alive (gap <= idle expiry) without re-alerting.
    let mut t = 0;
    while t + HOUR < hold {
        t += HOUR;
        assert!(det.observe(&sep(t, 1, 1)).unwrap().following.is_none(), "t = {t}");
    }
    assert!(det.observe(&sep(hold - 1, 1, 1)).unwrap().following.is_none());
    assert!(det.observe(&sep(hold, 1, 1)).unwrap().following.is_some());
}

// ------------------------------------------------------- state handling ----

#[test]
fn near_owner_never_alerts_by_default() {
    let mut det = FollowDetector::<4>::new(FollowPolicy::sensitive()).unwrap();
    for i in 0..10u64 {
        let s = with_state(
            i * 20 * MIN,
            u32::try_from(i).unwrap(),
            5,
            TrackerFormat::SamsungSmartTag,
            SeparationState::NearOwner,
        );
        let o = det.observe(&s).unwrap();
        assert!(o.following.is_none());
        assert!(o.info.is_none());
    }
}

#[test]
fn not_indicated_counts_by_default_but_not_when_separated_only() {
    let tile = |t: u64, b: u32| {
        with_state(t, b, 9, TrackerFormat::Tile, SeparationState::NotIndicated)
    };
    let mut d = FollowDetector::<4>::new(FollowPolicy::sensitive()).unwrap();
    let o = d.observe(&tile(0, 1)).unwrap();
    assert!(o.info.is_none()); // no state => no "separated nearby" info
    assert!(d.observe(&tile(30 * MIN, 2)).unwrap().following.is_some());

    let strict = FollowPolicy::sensitive().with_counted_states(StateFilter::SEPARATED_ONLY);
    let mut s = FollowDetector::<4>::new(strict).unwrap();
    s.observe(&tile(0, 1)).unwrap();
    assert!(s.observe(&tile(30 * MIN, 2)).unwrap().following.is_none());
}

#[test]
fn classified_not_indicated_trackers_follow_by_default_not_separated_only() {
    // End to end from advertisement bytes: Tile 0xFEED, Tile 0xFEEC and
    // FMDN 0x40. The FMDN EID is kept constant for the whole hour to
    // exercise the rule; a tag that follows the FHN spec rotates it about
    // every 1024 s (see `fmdn_without_utp_forms_a_new_identity_per_eid`).
    let salt = SessionSalt::new(SALT);
    let mut tile_feec = TILE.to_vec();
    tile_feec[2] = 0xEC;
    for adv in [TILE.to_vec(), tile_feec, fmdn_normal(0xAA)] {
        let cand = classify(&adv).unwrap();
        assert_eq!(cand.state(), SeparationState::NotIndicated);
        let key = CorrelationKey::derive(&salt, &cand, &addr(4));
        let strict_policy =
            FollowPolicy::default().with_counted_states(StateFilter::SEPARATED_ONLY);
        let mut counting = FollowDetector::<4>::new(FollowPolicy::default()).unwrap();
        let mut strict = FollowDetector::<4>::new(strict_policy).unwrap();
        for (minute, bucket) in [(0u64, 1u32), (30, 2), (60, 3)] {
            let s = Sighting::from_candidate(minute * MIN, LocationBucket(bucket), key, &cand);
            let o = counting.observe(&s).unwrap();
            assert!(o.info.is_none());
            assert_eq!(o.following.is_some(), minute == 60, "minute {minute}");
            if let Some(f) = o.following {
                assert_eq!(f.kind, FindingKind::CandidateFollowing);
                assert_eq!(f.severity, Severity::Warning);
                assert_eq!(f.state, SeparationState::NotIndicated);
                assert_eq!((f.distinct_buckets, f.span_s), (3, HOUR));
            }
            let o = strict.observe(&s).unwrap();
            assert!(o.info.is_none());
            assert!(o.following.is_none(), "minute {minute}");
        }
        // Tracked, but nothing was counted.
        let t = strict.get(key).unwrap();
        assert_eq!((t.sightings, t.distinct_buckets, t.span_s), (3, 0, 0));
        assert!(!t.alerted);
    }
}

#[test]
fn span_covers_uncounted_near_owner_period() {
    // Documented in src/follow.rs, "Span across uncounted periods".
    let tag = |t: u64, bucket: u32, state: SeparationState| {
        with_state(t * MIN, bucket, 6, TrackerFormat::SamsungSmartTag, state)
    };
    let policy = FollowPolicy::balanced().with_min_buckets(2);
    let mut det = FollowDetector::<2>::new(policy).unwrap();
    det.observe(&tag(0, 1, SeparationState::Separated)).unwrap();
    // Near-owner sightings add no bucket or span but keep the entry alive.
    for (t, bucket) in [(60u64, 8u32), (120, 9)] {
        let o = det.observe(&tag(t, bucket, SeparationState::NearOwner)).unwrap();
        assert!(o.following.is_none());
        let tr = det.get(CorrelationKey::from_raw(6)).unwrap();
        assert_eq!((tr.distinct_buckets, tr.span_s), (1, 0));
    }
    // 200 min after the first counted sighting (> 2 h idle expiry), but only
    // 80 min after the last sighting: same entry, span = whole interval.
    let o = det.observe(&tag(200, 2, SeparationState::Separated)).unwrap();
    assert!(!o.new_entry);
    let f = o.following.unwrap();
    assert_eq!((f.distinct_buckets, f.span_s, f.sightings), (2, 200 * MIN, 4));

    // Without the near-owner sightings the entry expires and starts fresh.
    let mut det = FollowDetector::<2>::new(policy).unwrap();
    det.observe(&tag(0, 1, SeparationState::Separated)).unwrap();
    let o = det.observe(&tag(200, 2, SeparationState::Separated)).unwrap();
    assert!(o.new_entry);
    assert_eq!(o.expired, 1);
    assert!(o.following.is_none());
}

#[test]
fn info_findings_are_emitted_once_per_entry() {
    let mut det = FollowDetector::<4>::new(FollowPolicy::balanced()).unwrap();
    let o = det.observe(&sep(0, 1, 1)).unwrap();
    let info = o.info.unwrap();
    assert_eq!(info.kind, FindingKind::SeparatedTrackerNearby);
    assert_eq!(info.severity, Severity::Info);
    assert!(det.observe(&sep(1, 1, 1)).unwrap().info.is_none());

    let unknown = with_state(
        2,
        1,
        2,
        TrackerFormat::UnknownRegistered(embedded_sec_ble_tracker_detect::Selector::ServiceData16 {
            uuid: 0xFCB2,
        }),
        SeparationState::NotIndicated,
    );
    let o = det.observe(&unknown).unwrap();
    assert_eq!(o.info.unwrap().kind, FindingKind::UnknownRegisteredTracker);
    assert!(det.observe(&unknown).unwrap().info.is_none());
}

// --------------------------------------------------- rotation handling ----

const SALT: [u8; 16] = [0x5A; 16];

/// Tile: 07 16 ED FE 02 00 AA AA (no documented stable fragment).
const TILE: [u8; 8] = [0x07, 0x16, 0xED, 0xFE, 0x02, 0x00, 0xAA, 0xAA];

fn find_my_full(fill: u8) -> Vec<u8> {
    let mut v = vec![0x1E, 0xFF, 0x4C, 0x00, 0x12, 0x19, 0x00];
    v.extend_from_slice(&[fill; 22]);
    v.extend_from_slice(&[0x00, 0x00]);
    v
}

fn fmdn_utp(eid_fill: u8) -> Vec<u8> {
    let mut v = vec![0x18, 0x16, 0xAA, 0xFE, 0x41];
    v.extend_from_slice(&[eid_fill; 20]);
    v
}

/// Same frame without UTP (frame type 0x40): no state, EID fragment.
fn fmdn_normal(eid_fill: u8) -> Vec<u8> {
    let mut v = fmdn_utp(eid_fill);
    v[4] = 0x40;
    v
}

fn addr(last: u8) -> [u8; 6] {
    [0x02, 0x00, 0x00, 0x00, 0x00, last]
}

/// Feeds the same advertisement-shaped sequence over 3 buckets / 60 min.
fn run(salt: &SessionSalt, advs: &[(Vec<u8>, [u8; 6])]) -> (usize, bool) {
    let mut det = FollowDetector::<8>::new(FollowPolicy::balanced()).unwrap();
    let mut alerted = false;
    for (i, (adv, a)) in advs.iter().enumerate() {
        let cand = classify(adv).unwrap();
        let key = CorrelationKey::derive(salt, &cand, a);
        let i = u64::try_from(i).unwrap();
        let bucket = u32::try_from(i.min(2)).unwrap() + 1;
        let s = Sighting::from_candidate(i * 30 * MIN, LocationBucket(bucket), key, &cand);
        alerted |= det.observe(&s).unwrap().following.is_some();
    }
    (det.len(), alerted)
}

#[test]
fn per_address_format_does_not_merge_rotated_addresses() {
    let salt = SessionSalt::new(SALT);
    // Tile with a new address at every sighting: three separate identities.
    let seq = [(TILE.to_vec(), addr(1)), (TILE.to_vec(), addr(2)), (TILE.to_vec(), addr(3))];
    assert_eq!(run(&salt, &seq), (3, false));
    // Same address: one identity, follows.
    let seq = [(TILE.to_vec(), addr(1)), (TILE.to_vec(), addr(1)), (TILE.to_vec(), addr(1))];
    assert_eq!(run(&salt, &seq), (1, true));
}

#[test]
fn stable_fragment_merges_across_reported_address_changes() {
    let salt = SessionSalt::new(SALT);
    let seq = [
        (find_my_full(0xAA), addr(1)),
        (find_my_full(0xAA), addr(2)),
        (find_my_full(0xAA), addr(3)),
    ];
    assert_eq!(run(&salt, &seq), (1, true));
    // A key rotation (new key bytes) starts a new identity.
    let seq = [
        (find_my_full(0xAA), addr(1)),
        (find_my_full(0xBB), addr(1)),
        (find_my_full(0xCC), addr(1)),
    ];
    assert_eq!(run(&salt, &seq), (3, false));
}

#[test]
fn fmdn_utp_correlates_by_fixed_address_while_eid_rotates() {
    let salt = SessionSalt::new(SALT);
    let seq = [
        (fmdn_utp(0xAA), addr(7)),
        (fmdn_utp(0xBB), addr(7)),
        (fmdn_utp(0xCC), addr(7)),
    ];
    assert_eq!(run(&salt, &seq), (1, true));
}

#[test]
fn fmdn_without_utp_forms_a_new_identity_per_eid() {
    // 0x40 frames are keyed by the EID, so a rotated EID is a new entry even
    // from the same address: counted, but never long enough to alert.
    let salt = SessionSalt::new(SALT);
    let seq = [
        (fmdn_normal(0xAA), addr(7)),
        (fmdn_normal(0xBB), addr(7)),
        (fmdn_normal(0xCC), addr(7)),
    ];
    assert_eq!(run(&salt, &seq), (3, false));
}

#[test]
fn salt_independence() {
    let s1 = SessionSalt::new([0x01; 16]);
    let s2 = SessionSalt::new([0x02; 16]);
    let seq = [
        (find_my_full(0xAA), addr(1)),
        (find_my_full(0xAA), addr(2)),
        (find_my_full(0xAA), addr(3)),
    ];
    // Detection does not depend on the salt...
    assert_eq!(run(&s1, &seq), run(&s2, &seq));
    // ...but the keys do (unlinkable across sessions).
    let adv = find_my_full(0xAA);
    let c = classify(&adv).unwrap();
    let k1 = CorrelationKey::derive(&s1, &c, &addr(1));
    let k2 = CorrelationKey::derive(&s2, &c, &addr(1));
    assert_ne!(k1, k2);
    let tile = classify(&TILE).unwrap();
    assert_ne!(
        CorrelationKey::derive(&s1, &tile, &addr(1)),
        CorrelationKey::derive(&s2, &tile, &addr(1))
    );
}

// --------------------------------------------------- expiry & eviction ----

#[test]
fn idle_expiry_boundary() {
    let policy = FollowPolicy::balanced();
    let idle = policy.idle_expiry_s;
    let mut det = FollowDetector::<4>::new(policy).unwrap();
    det.observe(&sep(0, 1, 1)).unwrap();
    // Exactly idle_expiry_s later: still tracked.
    let o = det.observe(&sep(idle, 1, 2)).unwrap();
    assert_eq!(o.expired, 0);
    assert!(det.get(CorrelationKey::from_raw(1)).is_some());
    // One second more: expired.
    assert_eq!(det.expire(idle + 1), 1);
    assert!(det.get(CorrelationKey::from_raw(1)).is_none());
    assert_eq!(det.len(), 1);
}

#[test]
fn expired_identity_starts_fresh() {
    let policy = FollowPolicy::balanced().with_min_span_s(0);
    let idle = policy.idle_expiry_s;
    let mut det = FollowDetector::<4>::new(policy).unwrap();
    det.observe(&sep(0, 1, 1)).unwrap();
    det.observe(&sep(1, 2, 1)).unwrap();
    let o = det.observe(&sep(2 + idle, 3, 1)).unwrap();
    assert_eq!(o.expired, 1);
    assert!(o.new_entry);
    assert!(o.following.is_none()); // only 1 bucket in the new entry
    assert_eq!(det.get(CorrelationKey::from_raw(1)).unwrap().distinct_buckets, 1);
}

#[test]
fn eviction_prefers_fewest_buckets() {
    let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
    det.observe(&sep(0, 1, 1)).unwrap();
    det.observe(&sep(1, 2, 1)).unwrap(); // key 1: 2 buckets, older
    det.observe(&sep(2, 1, 2)).unwrap(); // key 2: 1 bucket, newer
    let o = det.observe(&sep(3, 1, 3)).unwrap();
    assert!(o.new_entry && o.evicted);
    assert!(det.get(CorrelationKey::from_raw(1)).is_some());
    assert!(det.get(CorrelationKey::from_raw(2)).is_none());
    assert!(det.get(CorrelationKey::from_raw(3)).is_some());
}

#[test]
fn eviction_tie_breaks_on_last_seen_then_slot() {
    let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
    det.observe(&sep(0, 1, 1)).unwrap();
    det.observe(&sep(1, 1, 2)).unwrap();
    det.observe(&sep(2, 1, 3)).unwrap(); // evicts key 1 (least recently seen)
    assert!(det.get(CorrelationKey::from_raw(1)).is_none());
    assert!(det.get(CorrelationKey::from_raw(2)).is_some());

    let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
    det.observe(&sep(5, 1, 1)).unwrap(); // slot 0
    det.observe(&sep(5, 1, 2)).unwrap(); // slot 1, same last_seen
    det.observe(&sep(5, 1, 3)).unwrap(); // evicts slot 0 (key 1)
    assert!(det.get(CorrelationKey::from_raw(1)).is_none());
    assert!(det.get(CorrelationKey::from_raw(2)).is_some());
    assert_eq!(det.len(), 2);
}

#[test]
fn flood_does_not_displace_a_following_identity() {
    let mut det = FollowDetector::<4>::new(FollowPolicy::balanced()).unwrap();
    det.observe(&sep(0, 1, 1)).unwrap();
    det.observe(&sep(10 * MIN, 2, 1)).unwrap();
    det.observe(&sep(20 * MIN, 3, 1)).unwrap();
    // 100 single-sighting identities in bucket 3.
    for k in 100..200u32 {
        det.observe(&sep(20 * MIN + u64::from(k), 3, k)).unwrap();
    }
    assert!(det.get(CorrelationKey::from_raw(1)).is_some());
    let f = det.observe(&sep(60 * MIN, 3, 1)).unwrap().following;
    assert!(f.is_some());
}

// ---------------------------------------------------------- edge cases ----

#[test]
fn time_regression_is_rejected_without_state_change() {
    let mut det = FollowDetector::<4>::new(FollowPolicy::balanced()).unwrap();
    det.observe(&sep(10, 1, 1)).unwrap();
    assert_eq!(
        det.observe(&sep(9, 1, 2)),
        Err(ObserveError::TimeRegression { last_s: 10, got_s: 9 })
    );
    assert_eq!(det.len(), 1);
    // Equal time is accepted.
    assert!(det.observe(&sep(10, 1, 2)).is_ok());
}

#[test]
fn zero_capacity_detector() {
    let mut det = FollowDetector::<0>::new(FollowPolicy::balanced()).unwrap();
    assert_eq!(det.capacity(), 0);
    assert_eq!(det.observe(&sep(0, 1, 1)), Err(ObserveError::NoCapacity));
    assert!(det.is_empty());
}

#[test]
fn capacity_one_always_holds_latest_when_tied() {
    let mut det = FollowDetector::<1>::new(FollowPolicy::balanced()).unwrap();
    for k in 0..5u32 {
        let o = det.observe(&sep(u64::from(k), 1, k)).unwrap();
        assert_eq!(o.evicted, k > 0);
        assert_eq!(det.len(), 1);
        assert!(det.get(CorrelationKey::from_raw(k)).is_some());
    }
}

#[test]
fn extreme_times_do_not_overflow() {
    let policy = FollowPolicy::balanced().with_min_buckets(1);
    let mut det = FollowDetector::<2>::new(policy).unwrap();
    det.observe(&sep(u64::MAX - HOUR, 1, 1)).unwrap();
    let f = det.observe(&sep(u64::MAX, 1, 1)).unwrap().following.unwrap();
    assert_eq!(f.span_s, HOUR);
}

#[test]
fn clear_forgets_everything_including_time() {
    let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
    det.observe(&sep(100, 1, 1)).unwrap();
    det.clear();
    assert!(det.is_empty());
    assert!(det.observe(&sep(0, 1, 1)).is_ok());
    assert_eq!(det.tracked().count(), 1);
}

#[test]
fn findings_and_debug_carry_no_address_or_bucket() {
    let mut det = FollowDetector::<2>::new(FollowPolicy::balanced()).unwrap();
    let o = det.observe(&sep(0, 0x00C0_FFEE, 1)).unwrap();
    let text = format!("{o:?} {det:?}");
    assert!(!text.contains("12648430")); // 0x00C0FFEE in decimal
    assert!(!text.to_lowercase().contains("c0ffee"));
}
