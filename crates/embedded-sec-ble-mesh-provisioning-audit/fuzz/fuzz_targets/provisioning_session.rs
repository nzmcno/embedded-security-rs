#![no_main]

//! Input: records `[header, octets...]`. Bit 7 of the header is the direction,
//! bits 6 to 0 are the length (at most 127). A record of length 127 closes the
//! link before its octets are fed. Every record is fed, then the session is
//! assessed.

use embedded_sec_ble_mesh_provisioning_audit::{
    assess, Direction, Findings, Outcome, Policy, Protection, ProvisioningSession,
    UnprovisionedBeacon,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = UnprovisionedBeacon::parse(data);
    let _ = UnprovisionedBeacon::from_service_data(data);

    let mut session = ProvisioningSession::new();
    let _ = session.feed_beacon(data);
    let mut rest = data;
    let mut records = 0_usize;
    while let Some((&header, tail)) = rest.split_first() {
        let length = usize::from(header & 0x7F);
        let (record, next) = tail.split_at(length.min(tail.len()));
        let direction = if header & 0x80 == 0 {
            Direction::ProvisionerToDevice
        } else {
            Direction::DeviceToProvisioner
        };
        if length == 0x7F {
            session.link_closed();
        }
        let _ = session.feed_bytes(direction, record);
        records += 1;
        rest = next;
    }

    let summary = session.summary();
    assert_eq!(summary.pdus as usize, records);
    let mut findings = Findings::<8>::new();
    let result = assess(&summary, &Policy::new(), &mut findings);
    assert!(result.emitted >= 1);
    assert_eq!(result.emitted, findings.len() + result.dropped);
    if matches!(
        result.protection,
        Protection::DependsOnOobValue { .. } | Protection::DependsOnKeySource
    ) {
        assert_eq!(summary.outcome, Outcome::Completed);
        assert!(summary.missing.is_empty() && summary.anomalies.is_empty());
    }
});
