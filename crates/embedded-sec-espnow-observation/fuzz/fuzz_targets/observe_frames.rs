//! Fuzz target: parser and tracker must not panic and must stay within their
//! capacities.
//!
//! Input: records of a control octet, a time step octet, a length octet and
//! that many frame octets. Control bit 0 announces an FCS, bit 1 selects the
//! baseline, bit 2 puts a valid ESP-NOW prefix in front of the octets, because
//! random input rarely gets that far.
//!
//! Run later: `cargo +nightly fuzz run observe_frames`.
#![no_main]

use embedded_sec_espnow_observation::{
    Baseline, ExpectedLink, Fcs, Findings, LinkProtection, LinkTracker, MacAddr, RxMeta,
    TrackerConfig,
};
use libfuzzer_sys::fuzz_target;

const A: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 1]);
const B: MacAddr = MacAddr::new([2, 0, 0, 0, 0, 2]);

static LINKS: [ExpectedLink; 1] = [ExpectedLink::new(A, B, LinkProtection::Required)];

/// Action frame from A to B up to the Espressif OUI.
const PREFIX: [u8; 28] = [
    0xd0, 0, 0, 0, 2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x10, 0,
    127, 0x18, 0xfe, 0x34,
];

fuzz_target!(|data: &[u8]| {
    let listed = Baseline::new(&[], &LINKS);
    let mut tracker: LinkTracker<4, 2> = LinkTracker::new(TrackerConfig::DEFAULT);
    let mut findings: Findings<4> = Findings::new();
    let mut now_ms = 0u64;
    let mut rest = data;

    while let [control, step, len, tail @ ..] = rest {
        let (octets, next) = tail.split_at(usize::from(*len).min(tail.len()));
        rest = next;
        now_ms = now_ms.saturating_add(u64::from(*step) * 10);

        let fcs = if control & 1 != 0 { Fcs::Present } else { Fcs::Absent };
        let baseline = if control & 2 != 0 { &listed } else { &Baseline::NONE };
        let mut frame = Vec::new();
        if control & 4 != 0 {
            frame.extend_from_slice(&PREFIX);
        }
        frame.extend_from_slice(octets);

        let meta = RxMeta::new(now_ms, fcs).with_rssi(step.wrapping_sub(128) as i8);
        let _ = tracker.observe(&meta, &frame, baseline, &mut findings);
        assert!(findings.len() <= 4);
        findings.clear();
        assert!(tracker.links().count() <= 4);
    }
});
