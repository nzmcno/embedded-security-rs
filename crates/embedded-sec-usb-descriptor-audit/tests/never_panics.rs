//! Property tests: arbitrary input never panics and the walk always progresses.

use embedded_sec_usb_descriptor_audit::{
    audit_configuration, audit_device, descriptors, AuditConfig, ClassPattern, Findings, Policy,
    Speed,
};
use proptest::prelude::*;

fn speeds() -> impl Strategy<Value = Option<Speed>> {
    prop_oneof![
        Just(None),
        Just(Some(Speed::Low)),
        Just(Some(Speed::Full)),
        Just(Some(Speed::High)),
        Just(Some(Speed::Super)),
        Just(Some(Speed::SuperPlus)),
    ]
}

proptest! {
    #[test]
    fn descriptor_iterator_progresses(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut last: Option<usize> = None;
        let mut count = 0usize;
        for item in descriptors(&bytes) {
            count += 1;
            prop_assert!(count <= bytes.len() / 2 + 1);
            match item {
                Ok(raw) => {
                    if let Some(prev) = last {
                        prop_assert!(raw.offset() >= prev + 2);
                    }
                    prop_assert_eq!(raw.bytes().len(), usize::from(raw.length()));
                    last = Some(raw.offset());
                    let _ = raw.view();
                }
                Err(_) => {}
            }
        }
    }

    #[test]
    fn audit_device_never_panics(
        bytes in proptest::collection::vec(any::<u8>(), 0..40),
        speed in speeds(),
        max in proptest::option::of(any::<u8>()),
    ) {
        let mut config = AuditConfig::new();
        config.speed = speed;
        config.max_string_index = max;
        let mut findings: Findings<8> = Findings::new();
        let _ = audit_device(&bytes, &config, &mut findings);
        prop_assert!(findings.len() <= 8);
    }

    #[test]
    fn audit_configuration_never_panics(
        body in proptest::collection::vec(any::<u8>(), 0..400),
        total in any::<u16>(),
        interfaces in any::<u8>(),
        speed in speeds(),
    ) {
        // Valid-looking header so the walk reaches the random body.
        let mut bytes = vec![0x09, 0x02, 0, 0, interfaces, 0x01, 0x00, 0x80, 0x32];
        let [lo, hi] = total.to_le_bytes();
        bytes[2] = lo;
        bytes[3] = hi;
        bytes.extend_from_slice(&body);

        let expected = [ClassPattern::class(0x03)];
        let keyboards = [0u8, 1];
        let mut config = AuditConfig::new().with_policy(
            Policy::new().with_expected_classes(&expected).with_keyboard_interfaces(&keyboards),
        );
        config.speed = speed;
        let mut findings: Findings<16> = Findings::new();
        let summary = audit_configuration(&bytes, &config, &mut findings);
        prop_assert!(summary.is_ok());
        prop_assert!(findings.len() <= 16);
    }

    #[test]
    fn audit_configuration_raw_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        let mut findings: Findings<4> = Findings::new();
        let _ = audit_configuration(&bytes, &AuditConfig::new(), &mut findings);
    }
}
