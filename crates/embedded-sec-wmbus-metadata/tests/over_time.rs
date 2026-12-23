//! Several frames of the same meter.

mod common;

use common::*;
use embedded_sec_wmbus_metadata::{
    analyze, DeviceType, Error, FindingCode, Framing, IgnoredReason, Manufacturer, MeterAddress,
    Observation, Outcome, Protection, Tracker, TrackerPolicy,
};

/// Another meter: AAA, number 2.
const OTHER: [u8; 8] = [0x21, 0x04, 0x02, 0x00, 0x00, 0x00, 0x01, 0x07];

fn meter(number: u32) -> MeterAddress {
    let maker = Manufacturer::from_letters(*b"AAA").expect("letters");
    MeterAddress::new(maker, number, 1, DeviceType::new(0x07)).expect("number")
}

fn observe<const N: usize>(tracker: &mut Tracker<N>, frame: &[u8]) -> Observation {
    tracker.observe(&analyze(frame, Framing::CrcRemoved))
}

fn codes(observation: &Observation) -> Vec<FindingCode> {
    observation.findings.iter().map(|finding| finding.code).collect()
}

fn still_after(limit: u16) -> TrackerPolicy {
    let mut policy = TrackerPolicy::new();
    policy.still_limit = limit;
    policy
}

fn mode_0(access: u8) -> Vec<u8> {
    sent(&short_header(access, 0, &[0xAA; 4]))
}

fn mode_5(access: u8, seed: u8) -> Vec<u8> {
    sent(&short_header(access, 0x0510, &cipher(16, seed)))
}

/// Short extended link layer before a mode 5 frame.
fn linked(control: u8, access: u8, seed: u8) -> Vec<u8> {
    let mut upper = vec![0x8C, control, access];
    upper.extend(short_header(1, 0x0510, &cipher(16, seed)));
    sent(&upper)
}

/// Encrypted extended link layer. The access number stays 1 and the
/// transmission is not synchronous.
fn session(control: u8, progress: u32, seed: u8) -> Vec<u8> {
    let mut upper = vec![0x8D, control, 1];
    upper.extend_from_slice(&(0x2000_0000 | progress).to_le_bytes());
    upper.extend(cipher(12, seed));
    sent(&upper)
}

#[test]
fn slots_tell_meters_apart() {
    let mut tracker = Tracker::<4>::default();
    let first = observe(&mut tracker, &mode_5(1, 1));
    let other = observe(&mut tracker, &frame(SND_NR, OTHER, &short_header(1, 0, &[0xAA])));
    let second = observe(&mut tracker, &mode_5(2, 2));
    assert_eq!(first.outcome, Outcome::FirstFrame);
    assert_eq!(other.outcome, Outcome::FirstFrame);
    assert_eq!(second.outcome, Outcome::Compared);
    assert_eq!(first.slot, second.slot);
    assert_ne!(first.slot, other.slot);
    // No known meters were given.
    assert_eq!(first.known, None);
    assert!(first.findings.is_empty() && other.findings.is_empty());
    assert_eq!(tracker.len(), 2);
}

#[test]
fn weaker_protection() {
    let mut tracker = Tracker::<1>::default();
    assert!(observe(&mut tracker, &mode_7(1, 1)).findings.is_empty());
    // Every weaker frame is reported, not only the first one.
    for frame in [mode_5(2, 1), mode_5(3, 2), mode_0(4)] {
        assert_eq!(codes(&observe(&mut tracker, &frame)), [FindingCode::ProtectionWeakened]);
    }
    // Frames without data use mode 0 by rule.
    let empty = sent(&[0x8A, 5, 0, 0, 0]);
    assert!(observe(&mut tracker, &empty).findings.is_empty());
    let alarm = sent(&[0x74, 6, 0, 0, 0, 0xAA]);
    assert!(observe(&mut tracker, &alarm).findings.is_empty());
}

#[test]
fn a_changed_mode_that_is_not_weaker() {
    let mut tracker = Tracker::<1>::default();
    observe(&mut tracker, &mode_5(1, 1));
    let changed = [FindingCode::SecurityModeChanged];
    assert_eq!(codes(&observe(&mut tracker, &mode_7(1, 1))), changed);
    // Mode 8 cannot be judged, so it is not called weaker.
    let mode_8 = sent(&short_header(3, 0x0800, &cipher(16, 1)));
    assert_eq!(codes(&observe(&mut tracker, &mode_8)), changed);
    // Encryption by the link layer hides the mode.
    assert!(observe(&mut tracker, &session(0x00, 9, 1)).findings.is_empty());
}

#[test]
fn known_meters_and_expected_protection() {
    let mut tracker = Tracker::<3>::default();
    let slot = tracker
        .add_known(meter(1), Some(Protection::EncryptedWithAuthentication))
        .expect("room");
    let missing = tracker.add_known(meter(3), None).expect("room");
    assert_eq!(tracker.known_not_seen().collect::<Vec<_>>(), [slot, missing]);

    let seen = observe(&mut tracker, &mode_5(1, 1));
    assert_eq!(seen.slot, Some(slot));
    assert_eq!(seen.known, Some(true));
    assert_eq!(seen.outcome, Outcome::FirstFrame);
    assert_eq!(codes(&seen), [FindingCode::ProtectionWeakened]);
    assert_eq!(tracker.known_not_seen().collect::<Vec<_>>(), [missing]);

    // The finding for an unknown meter comes once.
    let unknown = frame(SND_NR, OTHER, &short_header(1, 0, &[0xAA]));
    let seen = observe(&mut tracker, &unknown);
    assert_eq!(seen.known, Some(false));
    assert_eq!(codes(&seen), [FindingCode::UnknownMeter]);
    assert!(observe(&mut tracker, &unknown).findings.is_empty());
}

#[test]
fn full_tracker_says_so_and_keeps_known_meters() {
    let mut tracker = Tracker::<1>::default();
    let slot = tracker.add_known(meter(1), None).expect("room");
    assert_eq!(tracker.add_known(meter(1), None), Ok(slot));
    assert_eq!(tracker.add_known(meter(2), None), Err(Error::TrackerFull));

    let seen = observe(&mut tracker, &frame(SND_NR, OTHER, &short_header(1, 0, &[0xAA])));
    assert_eq!(seen.outcome, Outcome::TrackerFull);
    assert_eq!(seen.slot, None);
    assert_eq!(seen.known, Some(false));
    assert_eq!(codes(&seen), [FindingCode::UnknownMeter]);

    let mut nothing = Tracker::<0>::default();
    assert_eq!(observe(&mut nothing, &mode_5(1, 1)).outcome, Outcome::TrackerFull);
    assert!(nothing.is_empty());
}

#[test]
fn making_room() {
    let mut tracker = Tracker::<2>::default();
    observe(&mut tracker, &mode_7(1, 1));
    tracker.add_known(meter(2), None).expect("room");
    tracker.forget_unknown();
    assert_eq!(tracker.len(), 1);

    // After removal the meter starts again, without the earlier level.
    let slot = observe(&mut tracker, &mode_7(1, 1)).slot.expect("tracked");
    assert!(tracker.remove(slot));
    assert!(!tracker.remove(slot));
    let again = observe(&mut tracker, &mode_5(1, 1));
    assert_eq!(codes(&again), [FindingCode::UnknownMeter]);
}

#[test]
fn message_counter() {
    let mut tracker = Tracker::<1>::default();
    observe(&mut tracker, &mode_7(5, 1));
    let back = observe(&mut tracker, &mode_7(4, 2));
    assert_eq!(codes(&back), [FindingCode::MessageCounterDecreased]);
    let reused = observe(&mut tracker, &mode_7(4, 3));
    assert_eq!(codes(&reused), [FindingCode::MessageCounterReused]);
    // The same frame once more proves nothing.
    assert!(observe(&mut tracker, &mode_7(4, 3)).findings.is_empty());
    assert!(observe(&mut tracker, &mode_7(6, 4)).findings.is_empty());
}

/// Mode 7 with a key number in the extension of the configuration field.
fn keyed(key: u8, counter: u32, seed: u8) -> Vec<u8> {
    let mut upper = authentication_layer(counter);
    let mut data = vec![0x10 | key];
    data.extend(cipher(16, seed));
    upper.extend(short_header(1, 0x0710, &data));
    sent(&upper)
}

#[test]
fn every_key_has_its_own_counter() {
    let mut tracker = Tracker::<1>::default();
    for frame in [keyed(0, 500, 1), keyed(8, 3, 2), keyed(0, 501, 3), keyed(8, 4, 4)] {
        assert!(observe(&mut tracker, &frame).findings.is_empty());
    }
    let back = observe(&mut tracker, &keyed(8, 3, 5));
    assert_eq!(codes(&back), [FindingCode::MessageCounterDecreased]);
    let reused = observe(&mut tracker, &keyed(0, 501, 6));
    assert_eq!(codes(&reused), [FindingCode::MessageCounterReused]);
    // A third key takes the place of the first one: no comparison, no finding.
    assert!(observe(&mut tracker, &keyed(1, 7, 7)).findings.is_empty());
}

#[test]
fn copies_from_a_repeater_are_not_compared() {
    let mut tracker = Tracker::<1>::default();
    observe(&mut tracker, &linked(0x20, 7, 1));
    // Hop bit set, same number, other content.
    let copy = observe(&mut tracker, &linked(0x30, 7, 2));
    assert_eq!(copy.outcome, Outcome::RepeaterCopy);
    assert!(copy.findings.is_empty());
}

#[test]
fn access_number() {
    let mut tracker = Tracker::<1>::new(still_after(3));
    observe(&mut tracker, &linked(0x20, 7, 1));
    let reused = observe(&mut tracker, &linked(0x20, 7, 2));
    assert_eq!(codes(&reused), [FindingCode::AccessNumberReused]);

    // Not synchronous: new content with the old number is allowed.
    let mut tracker = Tracker::<1>::new(still_after(3));
    for seed in 0..10 {
        assert!(observe(&mut tracker, &linked(0x00, 7, seed)).findings.is_empty(), "{seed}");
    }
    // A lower number can be the wrap at 256, or a new start.
    assert!(observe(&mut tracker, &linked(0x20, 6, 1)).findings.is_empty());
}

#[test]
fn number_that_stands_still() {
    let frame = linked(0x20, 7, 1);
    let mut tracker = Tracker::<1>::new(still_after(3));
    assert!(observe(&mut tracker, &frame).findings.is_empty());
    assert!(observe(&mut tracker, &frame).findings.is_empty());
    assert_eq!(codes(&observe(&mut tracker, &frame)), [FindingCode::NumberStandsStill]);
    // Reported once per run.
    assert!(observe(&mut tracker, &frame).findings.is_empty());

    let mut off = Tracker::<1>::new(still_after(0));
    for _ in 0..40 {
        assert!(observe(&mut off, &frame).findings.is_empty());
    }
}

#[test]
fn session_number() {
    let mut tracker = Tracker::<1>::default();
    assert!(observe(&mut tracker, &session(0x00, 100, 1)).findings.is_empty());
    let reused = observe(&mut tracker, &session(0x00, 100, 2));
    assert_eq!(codes(&reused), [FindingCode::SessionNumberReused]);
    // Another control field changes the key stream (bit 2 here).
    assert!(observe(&mut tracker, &session(0x04, 100, 3)).findings.is_empty());
    let back = observe(&mut tracker, &session(0x00, 99, 4));
    assert_eq!(codes(&back), [FindingCode::SessionNumberDecreased]);
    assert!(observe(&mut tracker, &session(0x00, 101, 5)).findings.is_empty());
}

#[test]
fn two_meters_behind_one_adapter() {
    let mut tracker = Tracker::<4>::default();
    let mut upper = vec![0x72];
    upper.extend_from_slice(&METER_IN_HEADER);
    upper.extend_from_slice(&[1, 0, 0, 0, 0xAA]);
    let first = observe(&mut tracker, &frame(RSP_UD, ADAPTER, &upper));
    // Identification number 2.
    upper[1] = 0x02;
    let second = observe(&mut tracker, &frame(RSP_UD, ADAPTER, &upper));
    assert_eq!(second.outcome, Outcome::FirstFrame);
    assert_ne!(first.slot, second.slot);
}

#[test]
fn frames_that_are_ignored() {
    let mut tracker = Tracker::<1>::default();
    let command = frame(0x53, METER, &[0x5A, 1, 0, 0, 0, 0xAA]);
    let acknowledge = frame(0x00, METER, &[0x8C, 0x00, 1]);
    for (bytes, reason) in [
        (command, IgnoredReason::NotFromMeter),
        (acknowledge, IgnoredReason::DirectionUnknown),
        (vec![1, 2, 3], IgnoredReason::NotReadable),
    ] {
        assert_eq!(observe(&mut tracker, &bytes).outcome, Outcome::Ignored(reason));
    }
    let unknown_framing = analyze(&mode_7(1, 1), Framing::Unknown);
    assert_eq!(
        tracker.observe(&unknown_framing).outcome,
        Outcome::Ignored(IgnoredReason::NotReadable)
    );
    assert!(tracker.is_empty());
}

#[test]
fn debug_shows_no_addresses() {
    let mut tracker = Tracker::<2>::default();
    observe(&mut tracker, &mode_5(1, 1));
    let text = format!("{tracker:?}");
    assert!(text.starts_with("Tracker { meters: 1, capacity: 2"), "{text}");
    assert!(!text.contains("address"));
}
