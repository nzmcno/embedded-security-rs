//! Replays a few synthetic management frames through the detector and prints
//! the (redacted) findings. Host-only example; all frames are plain byte
//! arrays with locally administered addresses and a made-up SSID.
//!
//! `cargo run --example wids_replay` (not run in the authoring phase).

use embedded_sec_wifi_mgmt_anomaly::{
    ChannelSet, DefaultDetector, DetectorConfig, KnownNetwork, MacAddr, Policy, RxMeta,
    SecurityClass,
};

static LAB_APS: [MacAddr; 1] = [MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x01])];
static NETWORKS: [KnownNetwork<'static>; 1] = [KnownNetwork::new(b"lab-net", SecurityClass::Rsn)
    .with_bssids(&LAB_APS)
    .with_channels(ChannelSet::from_channels(&[6]))
    .with_pmf_required(true)];

/// Beacon of the legitimate AP: SSID "lab-net", channel 6, RSN with MFPR.
static BEACON: [u8; 70] = [
    0x80, 0x00, 0x00, 0x00, // FC beacon, Duration
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // A2
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // A3 BSSID
    0x10, 0x00, // Sequence Control
    0x40, 0x42, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, // TSF 1_000_000 us
    0x64, 0x00, 0x11, 0x00, // Beacon Interval 100, Capability ESS|Privacy
    0x00, 0x07, b'l', b'a', b'b', b'-', b'n', b'e', b't', // SSID
    0x03, 0x01, 0x06, // DS Parameter Set: 6
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // RSN: version, group CCMP
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, // pairwise CCMP
    0x01, 0x00, 0x00, 0x0f, 0xac, 0x08, // AKM SAE
    0xc0, 0x00, // RSN Capabilities: MFPR | MFPC
];

/// Open beacon claiming the same SSID from another BSSID on channel 11.
static TWIN: [u8; 48] = [
    0x80, 0x00, 0x00, 0x00, // FC beacon, Duration
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x66, // A2
    0x02, 0x00, 0x00, 0x00, 0x00, 0x66, // A3 BSSID
    0x10, 0x00, // Sequence Control
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // TSF 16 us
    0x64, 0x00, 0x01, 0x00, // Beacon Interval 100, Capability ESS
    0x00, 0x07, b'l', b'a', b'b', b'-', b'n', b'e', b't', // SSID
    0x03, 0x01, 0x0b, // DS Parameter Set: 11
];

/// Unprotected broadcast Deauthentication claiming to come from the AP.
static SPOOFED_DEAUTH: [u8; 26] = [
    0xc0, 0x00, 0x00, 0x00, // FC deauth, Duration
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // A1 broadcast
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // A2
    0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // A3
    0x00, 0x00, // Sequence Control
    0x07, 0x00, // Reason Code 7
];

fn main() {
    let policy = Policy::new().with_networks(&NETWORKS);
    let Ok(mut detector) = DefaultDetector::new(DetectorConfig::new()) else {
        eprintln!("invalid configuration");
        return;
    };
    let mut feed: Vec<(RxMeta, &[u8])> = vec![
        (RxMeta::new(0, 6, -45), &BEACON[..]),
        (RxMeta::new(50, 11, -60), &TWIN[..]),
    ];
    for i in 0..5u64 {
        feed.push((RxMeta::new(100 + i * 10, 6, -40), &SPOOFED_DEAUTH[..]));
    }
    for (meta, frame) in feed {
        match detector.observe(meta, frame, &policy) {
            Ok(report) => {
                for finding in report.findings() {
                    println!("{finding}");
                }
            }
            Err(e) => println!("rejected frame: {e}"),
        }
    }
    let stats = detector.stats();
    println!(
        "frames={} deauth={} findings={} suppressed={}",
        stats.frames, stats.deauthentication, stats.findings, stats.findings_suppressed
    );
    for bucket in detector.reason_stats().as_slice() {
        println!("reason {} -> {} frames", bucket.code, bucket.total());
    }
}
