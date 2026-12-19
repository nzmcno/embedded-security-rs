//! Property tests: arbitrary input never panics and outputs stay bounded.

use embedded_sec_lora_metadata::{
    mac_commands, parse_phy_payload, Analyzer, Direction, LorawanVersion, PhyPayload, Policy,
    MAX_FINDINGS, MAX_MAC_COMMANDS,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
        for version in [LorawanVersion::V1_0, LorawanVersion::V1_1] {
            if let Ok(PhyPayload::Data(d)) = parse_phy_payload(&bytes, version) {
                prop_assert!(d.fopts.len() <= 15);
                prop_assert_eq!(d.mac_payload_len + 5, bytes.len());
                // Iteration is bounded by the FOpts length.
                prop_assert!(d.fopts_commands().count() <= 15);
            }
        }
    }

    #[test]
    fn mac_command_iteration_is_bounded(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        for dir in [Direction::Uplink, Direction::Downlink] {
            prop_assert!(mac_commands(&bytes, dir).count() <= bytes.len());
        }
    }

    #[test]
    fn analyzer_never_panics(
        msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..32)
    ) {
        let mut a = Analyzer::<4, 2, 3>::new(Policy::new());
        for m in &msgs {
            let r = a.analyze(m);
            prop_assert!(r.findings.len() <= MAX_FINDINGS);
            prop_assert!(r.mac_commands.len() <= MAX_MAC_COMMANDS);
        }
        prop_assert!(a.frame_counters().len() <= 4);
        prop_assert!(a.dev_nonces().len() <= 2);
    }
}
