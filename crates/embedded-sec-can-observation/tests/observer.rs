//! Integration tests through the public API. All frames are synthetic.

use embedded_sec_can_observation::{
    frame_bits, BusErrorKind, BusTiming, CanFinding, CanId, CanObserver, CanPolicy,
    ControllerStatus, ErrorState, FdFlags, FrameMeta, IdRule, Severity, StuffingAssumption,
};

fn sid(raw: u16) -> CanId {
    CanId::standard(raw).unwrap()
}

fn data(raw: u16, payload: &[u8], t: u64) -> FrameMeta {
    FrameMeta::classic(sid(raw), payload.len() as u8, payload, t).unwrap()
}

#[test]
fn periodic_message_statistics() {
    // ID 0x123, DLC 2, every 10 ms with ±0.5 ms tolerance.
    let rules = [IdRule::new(sid(0x123)).with_period(10_000, 500)];
    let mut o: CanObserver<'_, 8> = CanObserver::new(CanPolicy::new(&rules));
    // t = 0, 10 000, 20 100, 29 900 µs: intervals 10 000, 10 100, 9 800 (all within tolerance).
    let schedule: [(u64, [u8; 2]); 4] = [
        (0, [0x01, 0x02]),
        (10_000, [0x01, 0x02]),
        (20_100, [0x01, 0x03]),
        (29_900, [0x01, 0x04]),
    ];
    for (t, payload) in schedule {
        assert!(o.observe_frame(&data(0x123, &payload, t)).is_empty(), "t={t}");
    }
    let s = o.stats_for(sid(0x123)).unwrap();
    assert_eq!(s.count(), 4);
    assert_eq!(s.first_seen_us(), 0);
    assert_eq!(s.last_seen_us(), 29_900);
    assert_eq!(s.min_interval_us(), Some(9_800));
    assert_eq!(s.max_interval_us(), Some(10_100));
    // (10 000 + 10 100 + 9 800) / 3 = 29 900 / 3 = 9 966 (rounded down).
    assert_eq!(s.mean_interval_us(), Some(9_966));
    // Payload changed at frames 3 and 4.
    assert_eq!(s.payload_changes(), 2);
    assert_eq!(s.dlc_changes(), 0);

    // 15 ms gap: deviation 5 000 > 500.
    let out = o.observe_frame(&data(0x123, &[0x01, 0x04], 44_900));
    assert!(out.iter().any(|f| *f
        == CanFinding::PeriodDeviation {
            id: sid(0x123),
            interval_us: 15_000,
            expected_us: 10_000
        }));
}

#[test]
fn unknown_ids_only_with_allowlist() {
    // No rules: unknown-ID detection is off.
    let mut o: CanObserver<'_, 8> = CanObserver::default();
    assert!(o.observe_frame(&data(0x555, &[], 0)).is_empty());

    let rules = [IdRule::new(sid(0x100))];
    let mut o: CanObserver<'_, 8> = CanObserver::new(CanPolicy::new(&rules));
    assert!(o.observe_frame(&data(0x100, &[], 0)).is_empty());
    let out = o.observe_frame(&data(0x555, &[], 1));
    assert!(out.iter().any(|f| *f == CanFinding::UnknownId { id: sid(0x555) }));
    // Reported once per tracked ID (on first sighting).
    assert!(o.observe_frame(&data(0x555, &[], 2)).is_empty());
}

#[test]
fn standard_and_extended_ids_are_distinct() {
    let rules = [IdRule::new(sid(0x100))];
    let mut o: CanObserver<'_, 8> = CanObserver::new(CanPolicy::new(&rules));
    let ext = CanId::extended(0x100).unwrap();
    let f = FrameMeta::classic(ext, 0, &[], 0).unwrap();
    let out = o.observe_frame(&f);
    assert!(out.iter().any(|x| *x == CanFinding::UnknownId { id: ext }));
}

#[test]
fn table_exhaustion_with_unknown_flood() {
    let rules = [IdRule::new(sid(0x001))];
    let mut o: CanObserver<'_, 2> = CanObserver::new(CanPolicy::new(&rules));
    o.observe_frame(&data(0x001, &[], 0));
    o.observe_frame(&data(0x002, &[], 1)); // fills the table (UnknownId reported)
    let out = o.observe_frame(&data(0x003, &[], 2));
    assert!(out.contains_code("CAN-ID-TABLE-FULL"));
    assert!(out.contains_code("CAN-UNKNOWN-ID"));
    // Later untracked unknown IDs are still reported, table-full is not repeated.
    let out = o.observe_frame(&data(0x004, &[], 3));
    assert!(!out.contains_code("CAN-ID-TABLE-FULL"));
    assert!(out.contains_code("CAN-UNKNOWN-ID"));
    assert_eq!(o.untracked_frames(), 2);
    assert_eq!(o.tracked_ids(), 2);
    // Known tracked ID keeps working.
    assert!(o.observe_frame(&data(0x001, &[], 4)).is_empty());
    // clear_ids resets the table and the once-only flag.
    o.clear_ids();
    assert_eq!(o.tracked_ids(), 0);
}

#[test]
fn dlc_change_detected() {
    let mut o: CanObserver<'_, 4> = CanObserver::default();
    o.observe_frame(&data(0x10, &[1, 2, 3, 4], 0));
    let out = o.observe_frame(&data(0x10, &[1, 2], 1));
    assert!(out.iter().any(|f| *f
        == CanFinding::DlcChanged {
            id: sid(0x10),
            previous: 4,
            current: 2
        }));
}

#[test]
fn non_monotonic_timestamp() {
    let mut o: CanObserver<'_, 4> = CanObserver::default();
    o.observe_frame(&data(0x10, &[], 1_000));
    let out = o.observe_frame(&data(0x10, &[], 999));
    assert!(out.contains_code("CAN-NON-MONOTONIC-TIMESTAMP"));
    assert_eq!(o.stats_for(sid(0x10)).unwrap().interval_count(), 0);
}

#[test]
fn bus_load_estimate() {
    let mut p = CanPolicy::default();
    p.timing = Some(BusTiming::classic(500_000).unwrap());
    p.stuffing = StuffingAssumption::WorstCase;
    let mut o: CanObserver<'_, 4> = CanObserver::new(p);
    // 10 standard 8-byte frames, 1 ms apart: each 135 bits = 270 000 ns at 500 kbit/s.
    for i in 0..10u64 {
        o.observe_frame(&data(0x100, &[0; 8], i * 1_000));
    }
    // Window starts at the first frame (t = 0); at now = 10 000 µs:
    // 10 * 270 000 ns / 10 000 µs = 270 ‰.
    assert_eq!(o.bus_load_permille(10_000), Some(270));
    o.reset_bus_load(10_000);
    assert_eq!(o.bus_load_permille(20_000), Some(0));
}

#[test]
fn fd_frame_bits_public() {
    let f = FrameMeta::fd(sid(0x10), 13, &[0; 32], FdFlags { brs: true, esi: true }, 0).unwrap();
    // n = 32 > 16, so CRC-21 and 7 fixed stuff bits: data phase 1 + 4 + 256 + 4 + 21 + 7 = 293.
    let bits = frame_bits(&f, StuffingAssumption::None);
    assert_eq!(bits.data, 293);
    assert_eq!(bits.nominal, 30);
}

#[test]
fn error_burst_once_per_window() {
    let mut p = CanPolicy::default();
    p.error_burst_threshold = 3;
    p.error_window_us = 1_000;
    let mut o: CanObserver<'_, 1> = CanObserver::new(p);
    let mut bursts = 0;
    for i in 0..6u64 {
        let out = o.observe_error_frame(BusErrorKind::Stuff, i * 10);
        if out.contains_code("CAN-ERROR-BURST") {
            bursts += 1;
        }
    }
    assert_eq!(bursts, 1);
    assert_eq!(o.error_counters().stuff, 6);
    // New window after > 1 000 µs.
    let mut found = false;
    for i in 0..3u64 {
        let out = o.observe_error_frame(BusErrorKind::Crc, 5_000 + i);
        found |= out.contains_code("CAN-ERROR-BURST");
    }
    assert!(found);
    assert_eq!(o.error_counters().total_errors(), 9);
}

#[test]
fn controller_state_machine() {
    let mut o: CanObserver<'_, 1> = CanObserver::default();
    let warn = ControllerStatus {
        state: ErrorState::Warning,
        tec: 96,
        rec: 0,
    };
    assert!(o.observe_status(warn).contains_code("CAN-ERROR-WARNING"));
    // Same state again: no new finding.
    assert!(o.observe_status(warn).is_empty());
    let out = o.observe_status(ControllerStatus::from_counters(300, 0));
    assert_eq!(out.max_severity(), Some(Severity::High));
    assert_eq!(o.error_state(), ErrorState::BusOff);
    let out = o.observe_status(ControllerStatus::from_counters(0, 0));
    assert!(out.contains_code("CAN-RECOVERED"));
    assert_eq!(o.error_counters().warning_entries, 1);
}

#[test]
fn remote_frames_counted() {
    let mut o: CanObserver<'_, 2> = CanObserver::default();
    let r = FrameMeta::classic_remote(sid(0x20), 4, 0).unwrap();
    o.observe_frame(&r);
    o.observe_frame(&FrameMeta::classic_remote(sid(0x20), 4, 5).unwrap());
    let s = o.stats_for(sid(0x20)).unwrap();
    assert_eq!(s.remote_frames(), 2);
    assert_eq!(s.payload_changes(), 0);
}
