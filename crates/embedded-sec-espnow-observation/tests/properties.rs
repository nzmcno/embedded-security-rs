//! Property tests: no panic, bounded state, no payload in any output.

mod common;

use common::*;
use embedded_sec_espnow_observation::{
    inspect_frame, Baseline, Content, Fcs, Findings, LinkTracker, MacAddr, RxMeta, TrackerConfig,
};
use proptest::prelude::*;

static DEVICES: [MacAddr; 2] = [A, B];

/// Random octets, or a valid frame with one changed octet that is cut off
/// somewhere.
fn frames() -> impl Strategy<Value = Vec<u8>> {
    let templates = vec![
        plain(A, B, 1, 1),
        plain(A, ALL, 2, 2),
        plain_retry(A, B, 1, 1),
        plain(C, B, 3, 3),
        protected(A, B, 4, 4),
        with_elements(A, B, 0, 5, 5, &[element(0x12, 250), element(0x02, 9)]),
    ];
    let mutated = (
        proptest::sample::select(templates),
        any::<usize>(),
        any::<u8>(),
        any::<usize>(),
    )
        .prop_map(|(mut frame, position, value, cut)| {
            let position = position % frame.len();
            frame[position] = value;
            // Three of four frames keep their full length.
            if cut % 4 == 0 {
                frame.truncate((cut / 4) % (frame.len() + 1));
            }
            frame
        });
    prop_oneof![
        1 => proptest::collection::vec(any::<u8>(), 0..300),
        4 => mutated,
    ]
}

proptest! {
    #[test]
    fn inspect_never_panics(frame in frames(), fcs in any::<bool>()) {
        let fcs = if fcs { Fcs::Present } else { Fcs::Absent };
        if let Ok(seen) = inspect_frame(&frame, fcs) {
            prop_assert!(seen.sequence < 4096);
            prop_assert!(seen.fragment < 16);
            if let Content::EspNow(info) = seen.content {
                prop_assert!(info.elements >= 1);
                // 32 octets in front of the elements, 7 for each element.
                let used = 32 + 7 * usize::from(info.elements)
                    + usize::from(info.body_len) + info.trailing_len;
                prop_assert!(used <= frame.len());
            }
        }
    }

    #[test]
    fn tracker_stays_bounded(
        input in proptest::collection::vec((frames(), any::<u32>(), any::<i8>()), 0..60),
        with_baseline in any::<bool>(),
    ) {
        let baseline = if with_baseline {
            Baseline::new(&DEVICES, &[])
        } else {
            Baseline::NONE
        };
        let mut tracker: LinkTracker<3, 2> = LinkTracker::new(TrackerConfig::DEFAULT);
        let mut findings: Findings<4> = Findings::new();
        let calls = input.len();
        for (frame, now_ms, rssi) in input {
            let meta = RxMeta::new(u64::from(now_ms), Fcs::Absent).with_rssi(rssi);
            let _ = tracker.observe(&meta, &frame, &baseline, &mut findings);
            prop_assert!(findings.len() <= 4);
            findings.clear();
        }
        prop_assert_eq!(usize::try_from(tracker.stats().frames), Ok(calls));
        let pairs: std::collections::HashSet<_> = tracker
            .links()
            .map(|link| (link.sender, link.receiver))
            .collect();
        prop_assert!(tracker.links().count() <= 3);
        prop_assert_eq!(pairs.len(), tracker.links().count());
    }

    /// The body has no influence on the result apart from its length.
    #[test]
    fn the_body_does_not_matter(body in proptest::collection::vec(any::<u8>(), 0..=250)) {
        let reference = with_elements(A, B, 0, 1, 1, &[element(1, body.len())]);
        let mut frame = reference.clone();
        let start = frame.len() - body.len();
        frame[start..].copy_from_slice(&body);
        prop_assert_eq!(
            inspect_frame(&frame, Fcs::Absent),
            inspect_frame(&reference, Fcs::Absent)
        );
    }
}
