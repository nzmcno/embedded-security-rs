#![no_main]

use embedded_sec_ble_tracker_detect::{
    classify, Confidence, CorrelationKey, FollowDetector, FollowPolicy, LocationBucket,
    SeparationState, SessionSalt, Sighting, TrackerFormat, MAX_TRACKED_BUCKETS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Classification of arbitrary AD bytes.
    let salt = SessionSalt::new([0x5A; 16]);
    let candidate = classify(data);
    if let Some(c) = candidate {
        if matches!(c.format(), TrackerFormat::UnknownRegistered(_)) {
            assert_eq!(c.state(), SeparationState::NotIndicated);
            assert_eq!(c.confidence(), Confidence::Low);
        }
        let _ = CorrelationKey::derive(&salt, &c, &[0x02, 0, 0, 0, 0, 0x01]);
    }

    // 2. Drive the detector with records carved from the input:
    //    [dt, bucket, key, state] per 4 octets.
    let mut det = FollowDetector::<8>::new(FollowPolicy::sensitive()).unwrap();
    let mut now = 0u64;
    for rec in data.chunks_exact(4) {
        now = now.saturating_add(u64::from(rec[0]) * 60);
        let state = match rec[3] % 3 {
            0 => SeparationState::Separated,
            1 => SeparationState::NearOwner,
            _ => SeparationState::NotIndicated,
        };
        let format = candidate.map_or(TrackerFormat::Tile, |c| c.format());
        let s = Sighting::new(
            now,
            LocationBucket(u32::from(rec[1] % 16)),
            CorrelationKey::from_raw(u32::from(rec[2] % 32)),
            format,
            state,
        );
        let _ = det.observe(&s);
        assert!(det.len() <= 8);
        for t in det.tracked() {
            assert!(usize::from(t.distinct_buckets) <= MAX_TRACKED_BUCKETS);
        }
    }
});
