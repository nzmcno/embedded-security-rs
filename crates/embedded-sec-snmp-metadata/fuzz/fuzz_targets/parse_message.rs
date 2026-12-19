#![no_main]

use embedded_sec_snmp_metadata::ber::read_tlv;
use embedded_sec_snmp_metadata::{assess, Limits, Message, ParseOptions, Policy, Tally};
use libfuzzer_sys::fuzz_target;

const DEFAULTS: &[&[u8]] = &[b"public", b"private"];

fuzz_target!(|data: &[u8]| {
    let options = ParseOptions::new(Limits::DEFAULT).with_known_default_communities(DEFAULTS);

    if let Ok((tlv, rest)) = read_tlv(data) {
        assert_eq!(tlv.header_len() + tlv.content().len() + rest.len(), data.len());
    }

    let findings = assess(data, &options, &Policy::DEFAULT);
    assert!(findings.len() <= embedded_sec_snmp_metadata::MAX_FINDINGS);

    let parsed = Message::parse(data, &options);
    let mut tally = Tally::new();
    tally.observe_result(&parsed);
    if let Ok(message) = parsed {
        if let Some(pdu) = message.pdu() {
            let mut count = 0usize;
            for binding in pdu.varbinds() {
                // Parse validated every binding, so iteration must not fail.
                let binding = binding.expect("validated binding");
                let mut text = [0u8; 1536];
                // 128 arcs * (10 digits + '.') = 1408 bytes always fits.
                assert!(binding.name().write_dotted(&mut text).is_ok());
                count += 1;
            }
            assert_eq!(count, pdu.varbinds().len());
        }
    }
});
