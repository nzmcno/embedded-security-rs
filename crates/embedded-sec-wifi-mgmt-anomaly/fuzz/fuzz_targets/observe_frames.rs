#![no_main]

//! Splits the input into records `[len: u8][time delta: u8][channel: u8][frame: len bytes]`
//! and feeds them to a small detector. Asserts no panic and bounded state.

use embedded_sec_wifi_mgmt_anomaly::{
    parse_mgmt_frame, BodyView, Detector, DetectorConfig, MacAddr, MgmtFrame, Policy, RxMeta,
    MAX_FINDINGS_PER_FRAME,
};
use libfuzzer_sys::fuzz_target;

static PMF: [MacAddr; 1] = [MacAddr::new([0x02, 0, 0, 0, 0, 0x01])];

fuzz_target!(|data: &[u8]| {
    // Whole input as one frame.
    if let Ok(f) = parse_mgmt_frame(data) {
        assert_eq!(f.header().header_len() + f.body().len(), data.len());
        if let Ok(BodyView::Beacon(b)) = f.body_view() {
            assert!(b.elements.elements as usize <= embedded_sec_wifi_mgmt_anomaly::ELEMENT_WALK_LIMIT);
        }
    }
    let _ = MgmtFrame::parse_with_fcs(data);

    let cfg = DetectorConfig::new()
        .with_flood(500, 2, 2)
        .with_realert_interval_ms(100);
    let Ok(mut d) = Detector::<4, 2, 4, 4>::new(cfg) else {
        return;
    };
    let policy = Policy::new().with_pmf_required_bssids(&PMF);
    let mut rest = data;
    let mut now: u64 = 0;
    let mut records = 0usize;
    while let Some((&[len, delta, channel], tail)) = rest.split_first_chunk::<3>() {
        let take = usize::from(len).min(tail.len());
        let (frame, next) = tail.split_at(take);
        // Odd deltas step backwards to exercise reordering and resets.
        now = if delta % 2 == 1 {
            now.saturating_sub(u64::from(delta) * 50)
        } else {
            now.saturating_add(u64::from(delta))
        };
        if let Ok(report) = d.observe(RxMeta::new(now, channel, -50), frame, &policy) {
            assert!(report.len() <= MAX_FINDINGS_PER_FRAME);
        }
        assert!(d.bss_len() <= 4);
        assert!(d.flood_len() <= 2);
        records += 1;
        rest = next;
    }
    assert_eq!(d.stats().frames as usize, records);
});
