//! Fuzz target: parsing, validation, assessment and the monitor must never
//! panic on arbitrary datagrams. Not executed in the authoring phase.
#![no_main]

use embedded_sec_coap_policy::{
    assess_message, parse_message, parse_options, validate_message, validate_message_with_policy,
    CoapMonitor, CoapPolicy, Findings, MessageContext,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut policy = CoapPolicy::new()
        .with_required_oscore(true)
        .with_expected_uri_host("device.example");
    policy.max_transfer_size = Some(4_096);
    policy.max_block_size = Some(256);

    if let Ok(msg) = parse_message(data) {
        // Invariant: a parsed message's options iterate without errors.
        assert!(msg.options().all(|o| o.is_ok()));
        let mut findings: Findings<16> = Findings::new();
        validate_message(&msg, &mut findings);
        let strict = policy.with_strict_elective_options(true);
        validate_message_with_policy(&msg, &strict, &mut findings);
        for multicast in [false, true] {
            assess_message(&msg, &MessageContext::new(multicast), &policy, &mut findings);
        }
        assert!(findings.len() <= 16);
    }
    // The raw iterator must terminate and never panic on any region.
    let _ = parse_options(data).count();

    let mut monitor = CoapMonitor::new();
    let mut findings: Findings<4> = Findings::new();
    let _ = monitor.inspect(data, &MessageContext::default(), &policy, &mut findings);
});
