//! Property tests: any input gives a report, and a judgement or a finding.

use embedded_sec_wmbus_metadata::{
    analyze, crc16, probe_framing, CrcStatus, Framing, Protection, Report, Tracker, MAX_FINDINGS,
};
use proptest::prelude::*;

const FRAMINGS: [Framing; 4] =
    [Framing::FormatA, Framing::FormatB, Framing::CrcRemoved, Framing::Unknown];

fn check(report: &Report) -> Result<(), TestCaseError> {
    prop_assert!(report.findings.len() <= MAX_FINDINGS);
    prop_assert_eq!(report.findings.dropped(), 0);
    if !matches!(
        report.protection,
        Protection::NoApplicationData | Protection::EncryptedWithAuthentication
    ) {
        // Everything else has a reason in the list, except what is only
        // announced for a later fragment.
        let fragment = report.authentication_layer.is_some();
        prop_assert!(fragment || !report.findings.is_empty());
    }
    Ok(())
}

proptest! {
    #[test]
    fn any_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..320)) {
        for framing in FRAMINGS {
            check(&analyze(&bytes, framing))?;
        }
        let _ = probe_framing(&bytes);
    }

    /// The length byte is right, so the upper layers are reached.
    #[test]
    fn any_upper_layers(
        control in any::<u8>(),
        ci in prop_oneof![
            Just(0x7Au8), Just(0x72u8), Just(0x8Cu8), Just(0x8Du8), Just(0x8Fu8), Just(0x90u8),
            any::<u8>(),
        ],
        rest in proptest::collection::vec(any::<u8>(), 0..200),
    ) {
        let mut frame = vec![0, control, 0x21, 0x04, 1, 0, 0, 0, 1, 7, ci];
        frame.extend_from_slice(&rest);
        frame[0] = u8::try_from(frame.len() - 1).unwrap();
        check(&analyze(&frame, Framing::CrcRemoved))?;
    }

    #[test]
    fn one_flipped_bit_is_never_accepted(
        rest in proptest::collection::vec(any::<u8>(), 1..60),
        bit in any::<proptest::sample::Index>(),
    ) {
        let mut frame = Vec::new();
        let length = u8::try_from(rest.len() + 9).unwrap();
        let first = [length, 0x44, 0x21, 0x04, 1, 0, 0, 0, 1, 7];
        for block in core::iter::once(&first[..]).chain(rest.chunks(16)) {
            frame.extend_from_slice(block);
            frame.extend_from_slice(&crc16(block).to_be_bytes());
        }
        prop_assert_eq!(analyze(&frame, Framing::FormatA).crc, CrcStatus::Valid);
        // Bits of the length byte are left out: they change the expected size.
        let at = 8 + bit.index(frame.len() * 8 - 8);
        frame[at / 8] ^= 1 << (at % 8);
        prop_assert_eq!(analyze(&frame, Framing::FormatA).link, None);
    }

    #[test]
    fn tracker_stays_bounded(
        frames in proptest::collection::vec(
            (0u8..6, any::<u8>(), proptest::collection::vec(any::<u8>(), 0..40)), 0..40)
    ) {
        let mut tracker = Tracker::<3>::default();
        for (number, ci, rest) in &frames {
            let mut frame = vec![0, 0x44, 0x21, 0x04, *number, 0, 0, 0, 1, 7, *ci];
            frame.extend_from_slice(rest);
            frame[0] = u8::try_from(frame.len() - 1).unwrap();
            let observation = tracker.observe(&analyze(&frame, Framing::CrcRemoved));
            prop_assert_eq!(observation.findings.dropped(), 0);
            if let Some(slot) = observation.slot {
                prop_assert!(slot.index() < 3);
            }
        }
        prop_assert!(tracker.len() <= 3);
    }
}
