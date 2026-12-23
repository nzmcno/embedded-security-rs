//! Feeds a few synthetic ESP-NOW frames to the tracker and prints the result.
//!
//! Host-only example. Nothing is sent. On a device, the frames would come from
//! the receive-only sniffer callback.

use embedded_sec_espnow_observation::{
    Baseline, ExpectedLink, Fcs, Findings, LinkProtection, LinkTracker, MacAddr, RxMeta,
    TrackerConfig,
};

const GATEWAY: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
const SENSOR: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const STRANGER: [u8; 6] = [0x02, 0, 0, 0, 0, 0x66];

static LINKS: [ExpectedLink; 1] = [ExpectedLink::new(
    MacAddr::new(SENSOR),
    MacAddr::new(GATEWAY),
    LinkProtection::Required,
)];

/// Header of an action frame with Address 3 set to broadcast.
fn header(sender: [u8; 6], flags: u8, sequence: u16) -> Vec<u8> {
    let mut frame = vec![0xd0, flags, 0, 0];
    frame.extend(GATEWAY);
    frame.extend(sender);
    frame.extend([0xff; 6]);
    frame.extend((sequence << 4).to_le_bytes());
    frame
}

/// Unprotected version 1.0 frame with 4 body octets.
fn unprotected(sender: [u8; 6], sequence: u16) -> Vec<u8> {
    let mut frame = header(sender, 0, sequence);
    let [high, low] = sequence.to_be_bytes();
    frame.extend([127, 0x18, 0xfe, 0x34, 0, 0, high, low]);
    frame.extend([221, 9, 0x18, 0xfe, 0x34, 4, 1, 0, 0, 0, 0]);
    frame
}

/// CCMP header with key ID 3 and filler instead of encrypted content.
fn protected(sender: [u8; 6], sequence: u16) -> Vec<u8> {
    let mut frame = header(sender, 0x40, sequence);
    let [low, high] = sequence.to_le_bytes();
    frame.extend([low, high, 0, 0xe0, 0, 0, 0, 0]);
    frame.extend([0u8; 27]);
    frame
}

fn main() {
    let baseline = Baseline::new(&[], &LINKS);
    let mut tracker: LinkTracker<16, 4> = LinkTracker::new(TrackerConfig::DEFAULT);
    let mut findings: Findings<16> = Findings::new();

    let frames = [
        (0, protected(SENSOR, 1)),
        (500, unprotected(SENSOR, 2)),
        (900, unprotected(STRANGER, 1)),
    ];
    for (now_ms, frame) in &frames {
        let meta = RxMeta::new(*now_ms, Fcs::Absent)
            .with_channel(6)
            .with_rssi(-50);
        if let Err(error) = tracker.observe(&meta, frame, &baseline, &mut findings) {
            println!("{now_ms} ms: {error}");
        }
        for finding in findings.iter() {
            println!("{finding}");
        }
        findings.clear();
    }

    for link in tracker.links() {
        println!(
            "{} -> {}: {:?}",
            link.sender.redacted(),
            link.receiver.redacted(),
            link.state()
        );
    }
}
