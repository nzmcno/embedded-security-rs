//! Feeds two written-out synthetic frames into the monitor and prints the
//! findings: the planned root, then a stranger that claims to be the root.
//! Not executed in the authoring phase: `cargo run --example watch_segment`.

use embedded_sec_stp_observation::{
    Error, ExpectedBridge, Findings, MacAddr, SegmentKind, StpMonitor, StpMonitorConfig, StpPolicy,
    MAX_FINDINGS_PER_FRAME,
};

const CORE: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);
const BACKUP: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x02]);
const ACCESS: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x03]);

/// RST BPDU: root 4096/CORE, cost 20000, sender 32768/ACCESS.
const PLANNED: [u8; 53] = [
    0x01, 0x80, 0xC2, 0x00, 0x00, 0x00, // bridge group address
    0x02, 0x00, 0x00, 0x00, 0x01, 0x01, // port address
    0x00, 0x27, 0x42, 0x42, 0x03, // length 39, LLC
    0x00, 0x00, 0x02, 0x02, 0x3C, // protocol, version, type, flags
    0x10, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // root
    0x00, 0x00, 0x4E, 0x20, // cost
    0x80, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x03, // sender
    0x80, 0x01, // port
    0x01, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0F, 0x00, // 1 s, 20 s, 2 s, 15 s
    0x00, // version 1 length
];

/// RST BPDU: root and sender 0/02:00:00:00:00:66, topology change flag.
const STRANGER: [u8; 53] = [
    0x01, 0x80, 0xC2, 0x00, 0x00, 0x00, // bridge group address
    0x02, 0x00, 0x00, 0x00, 0x01, 0x66, // port address
    0x00, 0x27, 0x42, 0x42, 0x03, // length 39, LLC
    0x00, 0x00, 0x02, 0x02, 0x3D, // protocol, version, type, flags
    0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x66, // root
    0x00, 0x00, 0x00, 0x00, // cost
    0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x66, // sender
    0x80, 0x01, // port
    0x00, 0x00, 0x14, 0x00, 0x02, 0x00, 0x0F, 0x00, // 0 s, 20 s, 2 s, 15 s
    0x00, // version 1 length
];

fn main() -> Result<(), Error> {
    let roots = [
        ExpectedBridge::new(CORE).with_priority(4096)?,
        ExpectedBridge::new(BACKUP).with_priority(8192)?,
    ];
    let policy = StpPolicy {
        segment: SegmentKind::Edge {
            switch: Some(ACCESS),
        },
        expected_roots: Some(&roots),
        ..StpPolicy::DEFAULT
    };
    let mut monitor: StpMonitor<1, 8> = StpMonitor::new(StpMonitorConfig::DEFAULT);
    let mut findings: Findings<MAX_FINDINGS_PER_FRAME> = Findings::new();

    for (now_ms, frame) in [(0, &PLANNED), (2_000, &PLANNED), (3_000, &STRANGER)] {
        let outcome = monitor.observe_frame(&policy, frame, now_ms, &mut findings);
        println!("t={now_ms} ms {outcome:?}");
        for f in findings.iter() {
            println!("  [{}] {f:?}", f.severity());
        }
        findings.clear();
    }
    for tree in monitor.trees() {
        println!("{tree:?}");
    }
    Ok(())
}
