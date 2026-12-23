//! Links, baseline and findings.

mod common;

use common::*;
use embedded_sec_espnow_observation::{
    Baseline, Content, ExpectedLink, Fcs, FindingKind, Findings, FrameError, Issues, LinkProtection,
    LinkState, LinkTracker, ListStatus, MacAddr, Observation, ProtectedGuess, RxMeta, Severity,
    TrackerConfig,
};

const D: MacAddr = MacAddr::new([0x02, 0, 0, 0, 0, 0x0d]);

/// Tracker, output buffer and baseline together.
struct Setup<'a, const L: usize, const H: usize> {
    tracker: LinkTracker<L, H>,
    findings: Findings<16>,
    baseline: Baseline<'a>,
}

impl<'a, const L: usize, const H: usize> Setup<'a, L, H> {
    fn new(config: TrackerConfig, baseline: Baseline<'a>) -> Self {
        Self {
            tracker: LinkTracker::new(config),
            findings: Findings::new(),
            baseline,
        }
    }

    fn see(&mut self, meta: RxMeta, frame: &[u8]) -> Observation {
        self.tracker
            .observe(&meta, frame, &self.baseline, &mut self.findings)
            .expect("an action frame")
    }

    /// Feeds one frame and returns the codes it gave.
    fn codes(&mut self, now_ms: u64, frame: &[u8]) -> Vec<&'static str> {
        self.see(at(now_ms), frame);
        codes(&mut self.findings)
    }
}

fn setup(baseline: Baseline<'_>) -> Setup<'_, 8, 4> {
    Setup::new(TrackerConfig::DEFAULT, baseline)
}

/// Accepts the link A to B as unprotected, so that other findings stand alone.
static QUIET: [ExpectedLink; 1] = [ExpectedLink::new(A, B, LinkProtection::UnprotectedAccepted)];

fn quiet() -> Setup<'static, 8, 4> {
    setup(Baseline::new(&[], &QUIET))
}

#[test]
fn unprotected_unicast_is_reported_once_per_period() {
    let mut s = setup(Baseline::NONE);
    assert_eq!(s.codes(0, &plain(A, B, 1, 1)), ["ENO-001"]);
    assert!(s.codes(1, &plain(A, B, 2, 2)).is_empty());
    assert!(s.codes(59_999, &plain(A, B, 3, 3)).is_empty());
    assert_eq!(s.codes(60_000, &plain(A, B, 4, 4)), ["ENO-001"]);
    assert_eq!(s.tracker.stats().suppressed, 2);

    let link = s.tracker.link(A, B).expect("the link is stored");
    assert_eq!(link.state(), LinkState::Unprotected);
    assert_eq!(link.unprotected_frames, 4);
    assert_eq!(link.first_seen_ms, 0);
    assert_eq!(link.last_seen_ms, 60_000);
}

#[test]
fn group_frames_have_their_own_finding() {
    let mut s = setup(Baseline::NONE);
    s.see(at(0), &plain(A, ALL, 1, 1));
    let found = kind(&s.findings, "ENO-002");
    assert_eq!(found, Some(FindingKind::UnprotectedGroup { body_len: 5 }));
    assert_eq!(found.map(|kind| kind.severity()), Some(Severity::Low));
    assert_eq!(codes(&mut s.findings), ["ENO-002"]);
    let multicast = MacAddr::new([0x03, 0, 0, 0, 0, 1]);
    assert_eq!(s.codes(1, &plain(A, multicast, 2, 2)), ["ENO-002"]);
}

#[test]
fn a_protected_link_that_becomes_unprotected() {
    let mut s = setup(Baseline::NONE);
    assert!(s.codes(0, &protected(A, B, 1, 1)).is_empty());
    let state = s.tracker.link(A, B).map(|link| link.state());
    assert_eq!(state, Some(LinkState::Protected(ProtectedGuess::Likely)));

    s.see(at(10), &plain(A, B, 2, 7));
    assert_eq!(
        kind(&s.findings, "ENO-003"),
        Some(FindingKind::ProtectionDropped {
            earlier: ProtectedGuess::Likely
        })
    );
    assert_eq!(codes(&mut s.findings), ["ENO-003"]);
    let state = s.tracker.link(A, B).map(|link| link.state());
    assert_eq!(state, Some(LinkState::Mixed(ProtectedGuess::Likely)));

    // The other direction is another link.
    assert_eq!(s.codes(20, &plain(B, A, 1, 8)), ["ENO-001"]);

    // After a deliberate change the owner removes the link.
    let forgotten = s.tracker.forget(A, B).expect("the link was stored");
    assert_eq!(forgotten.protected_frames, 1);
    assert!(s.tracker.forget(A, B).is_none());
    assert_eq!(s.codes(30, &plain(A, B, 3, 9)), ["ENO-001"]);
}

#[test]
fn the_best_guess_is_kept() {
    let mut s = setup(Baseline::NONE);
    s.see(at(0), &protected_with(A, B, 0, 1, 1, 0, 20));
    let guess = |s: &Setup<'_, 8, 4>| s.tracker.link(A, B).and_then(|link| link.protected);
    assert_eq!(guess(&s), Some(ProtectedGuess::Possible));
    s.see(at(1), &protected(A, B, 2, 2));
    assert_eq!(guess(&s), Some(ProtectedGuess::Likely));
    s.see(at(2), &protected_with(A, B, 0, 3, 3, 0, 20));
    assert_eq!(guess(&s), Some(ProtectedGuess::Likely));
}

#[test]
fn required_protection_needs_no_memory() {
    let links = [ExpectedLink::new(A, B, LinkProtection::Required)];
    let mut s = setup(Baseline::new(&[], &links));
    s.see(at(0), &plain(A, B, 1, 1));
    assert_eq!(
        kind(&s.findings, "ENO-004"),
        Some(FindingKind::ProtectionMissing { earlier: None })
    );
    assert_eq!(codes(&mut s.findings), ["ENO-004"]);
    assert!(s.codes(100, &protected(A, B, 2, 1)).is_empty());
    s.see(at(60_000), &plain(A, B, 3, 2));
    assert_eq!(
        kind(&s.findings, "ENO-004"),
        Some(FindingKind::ProtectionMissing {
            earlier: Some(ProtectedGuess::Likely)
        })
    );
}

#[test]
fn accepted_links_are_quiet_until_protection_drops() {
    let mut s = quiet();
    assert!(s.codes(0, &plain(A, B, 1, 1)).is_empty());
    assert!(s.codes(1, &protected(A, B, 2, 1)).is_empty());
    assert_eq!(s.codes(2, &plain(A, B, 3, 2)), ["ENO-003"]);
}

#[test]
fn without_a_baseline_nothing_is_called_known() {
    let mut s = setup(Baseline::NONE);
    let seen = s.see(at(0), &plain(A, B, 1, 1));
    assert_eq!(seen.sender, ListStatus::NotChecked);
    assert_eq!(seen.receiver, ListStatus::NotChecked);
    assert_eq!(seen.link, ListStatus::NotChecked);
    assert!(seen.tracked);
}

#[test]
fn devices_outside_the_baseline() {
    let devices = [A, B];
    let severity = |s: &Setup<'_, 8, 4>| kind(&s.findings, "ENO-005").map(|kind| kind.severity());

    let mut s = setup(Baseline::new(&devices, &[]));
    s.see(at(0), &plain(C, B, 1, 1));
    assert_eq!(severity(&s), Some(Severity::High));
    assert_eq!(codes(&mut s.findings), ["ENO-005", "ENO-001"]);

    s.see(at(1), &plain(C, ALL, 2, 2));
    assert_eq!(severity(&s), Some(Severity::Medium));
    assert_eq!(codes(&mut s.findings), ["ENO-005"]);

    // Two foreign devices: reported as unknown, their protection is not.
    s.see(at(2), &plain(C, D, 3, 3));
    assert_eq!(severity(&s), Some(Severity::Low));
    assert_eq!(codes(&mut s.findings), ["ENO-005"]);

    assert_eq!(s.codes(3, &plain(A, C, 1, 4)), ["ENO-006", "ENO-001"]);
    assert_eq!(s.codes(4, &plain(A, B, 2, 5)), ["ENO-001"]);

    // A protected frame may not be ESP-NOW; the finding says so.
    let mut s = setup(Baseline::new(&devices, &[]));
    s.see(at(0), &protected(C, B, 1, 1));
    assert_eq!(
        kind(&s.findings, "ENO-005"),
        Some(FindingKind::UnknownSender {
            receiver: ListStatus::Listed,
            group: false,
            protected: Some(ProtectedGuess::Likely),
        })
    );
    assert_eq!(codes(&mut s.findings), ["ENO-005"]);
}

#[test]
fn a_link_that_is_not_listed() {
    let links = [ExpectedLink::new(A, B, LinkProtection::Unspecified)];
    let mut s = setup(Baseline::new(&[], &links));
    assert_eq!(s.codes(0, &plain(A, B, 1, 1)), ["ENO-001"]);
    assert_eq!(s.codes(1, &plain(B, A, 1, 2)), ["ENO-007", "ENO-001"]);
    assert_eq!(s.codes(2, &plain(A, ALL, 2, 3)), ["ENO-007", "ENO-002"]);
}

#[test]
fn ordinary_retries_are_not_repeats() {
    let mut s = quiet();
    assert!(s.codes(0, &plain(A, B, 1, 7)).is_empty());
    for now_ms in 1..=31 {
        assert!(s.codes(now_ms, &plain_retry(A, B, 1, 7)).is_empty());
    }
    assert!(s.codes(1_000, &plain_retry(A, B, 1, 7)).is_empty());
    let link = s.tracker.link(A, B).expect("stored");
    assert_eq!(link.retries, 32);
    assert_eq!(link.repeated, 0);

    // The same retry too late.
    s.see(at(1_001), &plain_retry(A, B, 1, 7));
    assert_eq!(
        kind(&s.findings, "ENO-008"),
        Some(FindingKind::RepeatedFrame {
            protected: false,
            same_sequence: true,
            retry_bit: true,
            age_ms: 1_001,
        })
    );
}

#[test]
fn repeats_without_retry_bit_or_with_another_sequence_number() {
    let mut s = quiet();
    s.see(at(0), &plain(A, B, 1, 7));
    s.see(at(5), &plain(A, B, 1, 7));
    assert_eq!(
        kind(&s.findings, "ENO-008"),
        Some(FindingKind::RepeatedFrame {
            protected: false,
            same_sequence: true,
            retry_bit: false,
            age_ms: 5,
        })
    );

    let mut s = quiet();
    s.see(at(0), &plain(A, B, 1, 7));
    s.see(at(5), &plain_retry(A, B, 2, 7));
    assert_eq!(
        kind(&s.findings, "ENO-008"),
        Some(FindingKind::RepeatedFrame {
            protected: false,
            same_sequence: false,
            retry_bit: true,
            age_ms: 5,
        })
    );
}

#[test]
fn only_the_last_h_transmissions_are_compared() {
    let mut s: Setup<'_, 8, 2> = Setup::new(TrackerConfig::DEFAULT, Baseline::new(&[], &QUIET));
    for (now_ms, random) in [(0, 1), (1, 2), (2, 3)] {
        let sequence = u16::try_from(now_ms).expect("small");
        assert!(s.codes(now_ms, &plain(A, B, sequence, random)).is_empty());
    }
    // Value 1 was pushed out by 2 and 3; value 3 is still there.
    assert!(s.codes(3, &plain(A, B, 3, 1)).is_empty());
    assert_eq!(s.codes(4, &plain(A, B, 4, 3)), ["ENO-008"]);
}

#[test]
fn without_a_history_retries_are_still_no_steps_back() {
    let mut s: Setup<'_, 8, 0> = Setup::new(TrackerConfig::DEFAULT, Baseline::new(&[], &QUIET));
    assert!(s.codes(0, &plain(A, B, 1, 7)).is_empty());
    for now_ms in 1..=10 {
        assert!(s.codes(now_ms, &plain_retry(A, B, 1, 7)).is_empty());
    }
}

#[test]
fn a_period_is_shared_by_all_findings_of_a_link() {
    let mut s = setup(Baseline::NONE);
    assert_eq!(s.codes(0, &plain(A, B, 1, 1)), ["ENO-001"]);
    let unknown = |sequence| with_elements(A, B, 0, sequence, 100, &[element(9, 5)]);
    assert_eq!(s.codes(59_000, &unknown(2)), ["ENO-015"]);
    // One second later the period of the link is over for both findings. The
    // random value is the same, so the repeat is found as well.
    let expected = ["ENO-015", "ENO-001", "ENO-008"];
    assert_eq!(s.codes(60_000, &unknown(3)), expected);
}

#[test]
fn packet_numbers() {
    let mut s = setup(Baseline::NONE);
    assert!(s.codes(0, &protected(A, B, 1, 5)).is_empty());
    assert!(s.codes(1, &protected(A, B, 2, 100)).is_empty());
    // A new sequence number does not hide the old packet number.
    s.see(at(2), &protected(A, B, 3, 100));
    assert_eq!(
        kind(&s.findings, "ENO-008"),
        Some(FindingKind::RepeatedFrame {
            protected: true,
            same_sequence: false,
            retry_bit: false,
            age_ms: 1,
        })
    );
    assert_eq!(codes(&mut s.findings), ["ENO-008"]);
    s.see(at(3), &protected(A, B, 4, 50));
    assert_eq!(
        kind(&s.findings, "ENO-009"),
        Some(FindingKind::PacketNumberWentBack {
            previous: 100,
            observed: 50,
        })
    );
    // An ordinary retry of a protected frame.
    let retry = protected_with(A, B, RETRY, 4, 50, 3, 20);
    s.findings.clear();
    assert!(s.codes(4, &retry).is_empty());
}

#[test]
fn two_interleaved_sequence_counters() {
    let mut s = quiet();
    let sequences = [100, 2_000, 101, 2_001, 102, 2_002];
    for (now_ms, sequence) in (0u64..).zip(sequences) {
        let random = u32::from(sequence);
        assert!(s.codes(now_ms, &plain(A, B, sequence, random)).is_empty());
    }
    // Steps back so far: 2000 to 101 and 2001 to 102. This is the third.
    s.see(at(6), &plain(A, B, 103, 103));
    assert_eq!(
        kind(&s.findings, "ENO-010"),
        Some(FindingKind::SequenceMismatch { steps: 3 })
    );
}

#[test]
fn restart_sleep_and_wrap_around_are_no_mismatch() {
    // One restart gives one step back.
    let mut s = quiet();
    for (now_ms, sequence) in (0u64..).zip([500, 501, 0, 1, 2, 3]) {
        let random = u32::from(sequence) + 1;
        assert!(s.codes(now_ms, &plain(A, B, sequence, random)).is_empty());
    }
    // 4095 is followed by 0.
    let mut s = quiet();
    for (now_ms, sequence) in (0u64..).zip([4_094, 4_095, 0, 1]) {
        let random = u32::from(sequence) + 1;
        assert!(s.codes(now_ms, &plain(A, B, sequence, random)).is_empty());
    }
    // A sensor that always wakes up with sequence number 0: more than 1 s
    // apart is not compared, exactly 1 s is.
    let mut s = quiet();
    for wake in 0u32..6 {
        let now_ms = u64::from(wake) * 1_001;
        assert!(s.codes(now_ms, &plain(A, B, 0, wake)).is_empty());
    }
    let mut s = quiet();
    for wake in 0u32..3 {
        let now_ms = u64::from(wake) * 1_000;
        assert!(s.codes(now_ms, &plain(A, B, 0, wake)).is_empty());
    }
    assert_eq!(s.codes(3_000, &plain(A, B, 0, 3)), ["ENO-010"]);
}

#[test]
fn steps_back_are_counted_within_a_window() {
    // Pairs of frames; each second frame is a step back. The window starts
    // with the first step at 10 ms and is 10 s long.
    let run = |last_pair: u64| {
        let mut s = quiet();
        let mut random = 0;
        let mut all = Vec::new();
        for start in [0, 5_000, last_pair] {
            for (offset, sequence) in [(0, 20), (10, 5)] {
                random += 1;
                all.extend(s.codes(start + offset, &plain(A, B, sequence, random)));
            }
        }
        all
    };
    assert_eq!(run(9_999), ["ENO-010"]); // third step at 10 009 ms
    assert!(run(10_000).is_empty()); // third step at 10 010 ms: new window
}

#[test]
fn signal_level_jumps() {
    let run = |levels: &[i8]| {
        let mut s = quiet();
        for (index, rssi) in (0u16..).zip(levels) {
            let meta = at(u64::from(index)).with_rssi(*rssi);
            s.see(meta, &plain(A, B, index, u32::from(index)));
        }
        kind(&s.findings, "ENO-011")
    };
    assert_eq!(run(&[-40, -70, -40]), None);
    assert_eq!(
        run(&[-40, -70, -40, -70]),
        Some(FindingKind::SignalMismatch {
            jumps: 3,
            last_jump_db: 30
        })
    );
    assert_eq!(run(&[-40, -59, -40, -59, -40]), None); // 19 dB
    assert!(run(&[-40, -60, -40, -60]).is_some()); // 20 dB
    assert!(run(&[-128, 127, -128, 127]).is_some()); // no overflow
}

#[test]
fn rates() {
    let config = TrackerConfig {
        link_rate_limit: 3,
        total_rate_limit: 5,
        ..TrackerConfig::DEFAULT
    };
    let links = [
        ExpectedLink::new(A, B, LinkProtection::UnprotectedAccepted),
        ExpectedLink::new(B, A, LinkProtection::UnprotectedAccepted),
    ];
    let mut s: Setup<'_, 4, 4> = Setup::new(config, Baseline::new(&[], &links));
    for index in 0u16..3 {
        let frame = plain(A, B, index, u32::from(index));
        assert!(s.codes(u64::from(index), &frame).is_empty());
    }
    s.see(at(3), &plain(A, B, 3, 3));
    assert_eq!(
        kind(&s.findings, "ENO-012"),
        Some(FindingKind::HighLinkRate {
            frames: 4,
            limit: 3
        })
    );
    s.findings.clear();
    // The fifth and sixth frame in total come from another sender.
    assert!(s.codes(4, &plain(B, A, 1, 11)).is_empty());
    s.see(at(5), &plain(B, A, 2, 12));
    assert_eq!(
        kind(&s.findings, "ENO-013"),
        Some(FindingKind::HighTotalRate {
            frames: 6,
            limit: 5
        })
    );
}

#[test]
fn limits_of_zero_turn_checks_off() {
    let config = TrackerConfig {
        sequence_steps: 0,
        signal_jumps: 0,
        link_rate_limit: 0,
        total_rate_limit: 0,
        ..TrackerConfig::DEFAULT
    };
    let mut s: Setup<'_, 4, 4> = Setup::new(config, Baseline::new(&[], &QUIET));
    for index in 0u32..500 {
        let rssi = if index % 2 == 0 { -30 } else { -90 };
        s.see(at(0).with_rssi(rssi), &plain(A, B, 0, index));
    }
    assert!(codes(&mut s.findings).is_empty());
}

#[test]
fn deviations_and_versions() {
    let mut s = quiet();
    let mut with_fcs = plain(A, B, 1, 1);
    with_fcs.extend([1, 2, 3, 4]);
    s.see(at(0), &with_fcs);
    assert_eq!(
        kind(&s.findings, "ENO-014"),
        Some(FindingKind::Malformed {
            issues: Issues::TRAILING_BYTES,
            trailing_len: 4,
        })
    );
    s.findings.clear();
    // The same deviation is held back, a new one is not.
    let mut again = plain(A, B, 2, 2);
    again.extend([1, 2, 3, 4]);
    assert!(s.codes(1, &again).is_empty());
    let reserved = with_elements(A, B, 0, 3, 3, &[element(0x81, 5)]);
    assert_eq!(s.codes(2, &reserved), ["ENO-014"]);

    let unknown = with_elements(A, B, 0, 4, 4, &[element(9, 5)]);
    assert_eq!(s.codes(3, &unknown), ["ENO-015"]);
}

#[test]
fn protected_bit_on_a_readable_body_is_no_protection() {
    let mut s = setup(Baseline::NONE);
    let frame = with_elements(A, B, PROTECTED, 1, 1, &[element(1, 5)]);
    assert_eq!(s.codes(0, &frame), ["ENO-014"]);
    let state = s.tracker.link(A, B).map(|link| link.state());
    assert_eq!(state, Some(LinkState::Undetermined));
}

#[test]
fn unclear_frames_are_returned_and_counted() {
    let mut s = setup(Baseline::NONE);
    // Address 3 is the receiver.
    let mut unclear = protected(A, B, 1, 1);
    unclear[16..22].copy_from_slice(&B.octets());
    let seen = s.see(at(0), &unclear);
    assert!(matches!(
        seen.frame.content,
        Content::Protected(info) if info.guess == ProtectedGuess::CannotTell
    ));
    assert!(!seen.tracked);

    let mut fragment = plain(A, B, 1, 1);
    fragment[22] |= 2;
    assert_eq!(s.see(at(1), &fragment).frame.content, Content::Fragment);

    let mut other = plain(A, B, 1, 1);
    other[24] = 3;
    s.see(at(2), &other);
    assert!(codes(&mut s.findings).is_empty());
    assert_eq!(s.tracker.links().count(), 0);

    let stats = s.tracker.stats();
    assert_eq!(stats.frames, 3);
    assert_eq!(stats.protected_unclear, 1);
    assert_eq!(stats.fragments, 1);
    assert_eq!(stats.other_action, 1);
}

#[test]
fn errors_are_returned_and_counted() {
    let mut tracker: LinkTracker<4, 4> = LinkTracker::new(TrackerConfig::DEFAULT);
    let mut findings: Findings<4> = Findings::new();
    let mut beacon = plain(A, B, 1, 1);
    beacon[0] = 0x80;
    let result = tracker.observe(&at(0), &beacon, &Baseline::NONE, &mut findings);
    assert_eq!(
        result.err(),
        Some(FrameError::NotAction {
            frame_type: 0,
            subtype: 8
        })
    );
    let cut = plain(A, B, 1, 1);
    let meta = RxMeta::new(1, Fcs::Absent);
    assert!(tracker
        .observe(&meta, &cut[..30], &Baseline::NONE, &mut findings)
        .is_err());
    assert_eq!(tracker.stats().frames, 2);
    assert_eq!(tracker.stats().not_action, 1);
    assert_eq!(tracker.stats().unreadable, 1);
    assert!(findings.is_empty());
}

#[test]
fn espressif_frames_that_are_not_esp_now() {
    let mut s = setup(Baseline::NONE);
    let mut frame = plain(A, B, 1, 1);
    frame[37] = 1; // element type
    assert_eq!(s.codes(0, &frame), ["ENO-016"]);
    assert!(s.codes(1, &frame).is_empty());
    assert_eq!(s.tracker.stats().espressif_other, 2);
    assert_eq!(s.tracker.stats().suppressed, 1);
}

#[test]
fn a_group_address_as_sender_is_not_stored() {
    let mut s = setup(Baseline::NONE);
    let group = MacAddr::new([0x03, 0, 0, 0, 0, 1]);
    let seen = s.see(at(0), &plain(group, B, 1, 1));
    assert!(!seen.tracked);
    assert_eq!(codes(&mut s.findings), ["ENO-014", "ENO-001"]);
    assert_eq!(s.tracker.stats().not_stored, 1);
}

#[test]
fn a_group_address_as_sender_is_an_unknown_sender() {
    let links = [ExpectedLink::new(A, B, LinkProtection::Unspecified)];
    let mut s = setup(Baseline::new(&[], &links));
    let group = MacAddr::new([0x03, 0, 0, 0, 0, 1]);
    let seen = s.see(at(0), &plain(group, B, 1, 1));
    assert_eq!(seen.sender, ListStatus::NotListed);
    let severity = kind(&s.findings, "ENO-005").map(|kind| kind.severity());
    assert_eq!(severity, Some(Severity::High));
    assert_eq!(codes(&mut s.findings), ["ENO-014", "ENO-005", "ENO-001"]);
    assert_eq!(s.codes(1, &plain(group, ALL, 2, 2)), ["ENO-014", "ENO-005"]);
}

#[test]
fn a_finding_that_did_not_fit_comes_again() {
    // Each frame gives ENO-005 and ENO-001, but there is room for one.
    let devices = [A, B];
    let baseline = Baseline::new(&devices, &[]);
    let mut tracker: LinkTracker<4, 4> = LinkTracker::new(TrackerConfig::DEFAULT);
    let mut one: Findings<1> = Findings::new();
    let mut given = Vec::new();
    for sequence in 1u16..=3 {
        let frame = plain(C, B, sequence, u32::from(sequence));
        tracker
            .observe(&at(u64::from(sequence)), &frame, &baseline, &mut one)
            .expect("an action frame");
        given.push((one.iter().next().map(|finding| finding.code()), one.dropped()));
        one.clear();
    }
    assert_eq!(
        given,
        [(Some("ENO-005"), 1), (Some("ENO-001"), 0), (None, 0)]
    );
    // ENO-005 in the second frame, both in the third.
    assert_eq!(tracker.stats().suppressed, 3);

    // The same for findings that belong to no link.
    let mut other = plain(A, B, 1, 1);
    other[37] = 1; // element type
    let mut none: Findings<0> = Findings::new();
    tracker
        .observe(&at(10), &other, &baseline, &mut none)
        .expect("an action frame");
    assert_eq!(none.dropped(), 1);
    tracker
        .observe(&at(11), &other, &baseline, &mut one)
        .expect("an action frame");
    assert_eq!(codes(&mut one), ["ENO-016"]);
}

#[test]
fn a_protected_sensor_that_starts_again_after_each_sleep() {
    // Packet number and sequence number are 2 in every wake phase: ENO-008,
    // but once per period and not as a step back.
    let mut s = setup(Baseline::NONE);
    assert!(s.codes(0, &protected(A, B, 2, 2)).is_empty());
    assert_eq!(s.codes(30_000, &protected(A, B, 2, 2)), ["ENO-008"]);
    assert!(s.codes(60_000, &protected(A, B, 2, 2)).is_empty());
    assert_eq!(s.codes(90_000, &protected(A, B, 2, 2)), ["ENO-008"]);
}

#[test]
fn the_least_recent_link_is_replaced() {
    let mut s: Setup<'_, 2, 4> = Setup::new(TrackerConfig::DEFAULT, Baseline::NONE);
    s.see(at(0), &plain(A, B, 1, 1));
    s.see(at(1), &plain(A, C, 1, 2));
    s.see(at(2), &plain(A, B, 2, 3));
    s.see(at(3), &plain(B, A, 1, 4));
    assert!(s.tracker.link(A, B).is_some());
    assert!(s.tracker.link(A, C).is_none());
    assert!(s.tracker.link(B, A).is_some());
    assert_eq!(s.tracker.stats().evictions, 1);
}

#[test]
fn a_flood_of_unknown_senders_does_not_push_out_the_baseline() {
    let devices = [A, B];
    let mut s: Setup<'_, 1, 4> =
        Setup::new(TrackerConfig::DEFAULT, Baseline::new(&devices, &[]));
    s.see(at(0), &protected(A, B, 1, 1));
    for last in 0x10u8..0x74 {
        let stranger = MacAddr::new([0x02, 0, 0, 0, 1, last]);
        let seen = s.see(at(1), &plain(stranger, B, 1, 1));
        assert!(!seen.tracked);
        assert_eq!(seen.sender, ListStatus::NotListed);
        assert_eq!(codes(&mut s.findings), ["ENO-005", "ENO-001"]);
    }
    assert_eq!(s.tracker.stats().not_stored, 100);
    assert_eq!(s.codes(2, &plain(A, B, 2, 2)), ["ENO-003"]);

    // The other way round, a listed link replaces a stranger.
    let mut s: Setup<'_, 1, 4> =
        Setup::new(TrackerConfig::DEFAULT, Baseline::new(&devices, &[]));
    s.see(at(0), &plain(C, B, 1, 1));
    s.see(at(1), &plain(A, B, 1, 2));
    assert!(s.tracker.link(A, B).is_some_and(|link| link.kept));
    assert_eq!(s.tracker.stats().evictions, 1);
}

#[test]
fn without_a_table_nothing_is_held_back() {
    let mut s: Setup<'_, 0, 0> = Setup::new(TrackerConfig::DEFAULT, Baseline::NONE);
    for now_ms in 0..3 {
        let seen = s.see(at(now_ms), &plain(A, B, 1, 1));
        assert!(!seen.tracked);
        assert_eq!(codes(&mut s.findings), ["ENO-001"]);
    }
}

#[test]
fn a_clock_that_runs_backwards_does_no_harm() {
    let mut s = quiet();
    s.see(at(100_000), &plain(A, B, 1, 1));
    s.see(at(5), &plain(A, B, 2, 2));
    let link = s.tracker.link(A, B).expect("stored");
    assert_eq!(link.last_seen_ms, 100_000);
}

#[test]
fn clear_starts_again() {
    let mut s = setup(Baseline::NONE);
    s.see(at(0), &plain(A, B, 1, 1));
    s.tracker.clear();
    assert_eq!(s.tracker.links().count(), 0);
    assert_eq!(s.tracker.stats().frames, 0);
    assert_eq!(s.tracker.config(), &TrackerConfig::DEFAULT);
}

#[test]
fn findings_print_no_full_address() {
    let sender = MacAddr::new([0x02, 0, 0, 0xab, 0xcd, 0xef]);
    let mut s = setup(Baseline::NONE);
    s.see(at(7).with_channel(6).with_rssi(-48), &plain(sender, B, 1, 1));
    let finding = s.findings.iter().next().copied().expect("one finding");
    assert_eq!(
        format!("{finding}"),
        "ENO-001 [medium] t=7 ms ch=6 rssi=-48 dBm 02:00:00:**:**:** -> \
         02:00:00:**:**:**: unprotected unicast frame, 5 body octets"
    );
    // 0xcd = 205 and 0xab = 171 in decimal.
    let debug = format!("{finding:?} {:?}", s.tracker);
    for part in ["ab:cd", "205", "171"] {
        assert!(!debug.contains(part), "{part} in {debug}");
    }
    // The operator can still get the address.
    assert_eq!(finding.sender, sender);
}
