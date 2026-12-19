//! Feed a synthetic CAN trace into the observer and print statistics and findings.
//!
//! Run later (not run in the authoring phase): `cargo run --example bus_stats`.

use embedded_sec_can_observation::{
    BusErrorKind, BusTiming, CanId, CanObserver, CanPolicy, ControllerStatus, FrameMeta, IdRule,
};

fn main() {
    let speed = CanId::standard(0x0C4).unwrap();
    let doors = CanId::standard(0x3A0).unwrap();
    let rules = [
        IdRule::new(speed).with_period(10_000, 1_000).with_dlc(8),
        IdRule::new(doors).with_period(100_000, 10_000).with_dlc(2),
    ];
    let mut policy = CanPolicy::new(&rules);
    policy.timing = BusTiming::classic(500_000).ok();
    let mut observer: CanObserver<'_, 32> = CanObserver::new(policy);

    let report = |label: &str, findings: embedded_sec_can_observation::Findings| {
        for f in findings.iter() {
            println!("{label}: {:?} {f}", f.severity());
        }
    };

    // 100 ms of synthetic traffic: speed every 10 ms, doors every 100 ms.
    for i in 0..10u64 {
        let t = i * 10_000;
        let payload = [i as u8, 0, 0, 0, 0, 0, 0, 0];
        report("frame", observer.observe_frame(&FrameMeta::classic(speed, 8, &payload, t).unwrap()));
    }
    report("frame", observer.observe_frame(&FrameMeta::classic(doors, 2, &[0, 1], 0).unwrap()));
    // An identifier outside the allowlist, with an unusual DLC.
    let stranger = CanId::standard(0x7DF).unwrap();
    report("frame", observer.observe_frame(&FrameMeta::classic(stranger, 8, &[0x02, 0x01, 0, 0, 0, 0, 0, 0], 95_000).unwrap()));
    // Controller-reported errors and state.
    report("error", observer.observe_error_frame(BusErrorKind::Stuff, 96_000));
    report("status", observer.observe_status(ControllerStatus::from_counters(130, 4)));

    for s in observer.iter_stats() {
        println!("{s:?}");
    }
    println!("bus load ≈ {:?} ‰", observer.bus_load_permille(100_000));
}
