//! Audit synthetic GATT metadata against a caller policy.
//!
//! Run later (not executed in the authoring phase):
//! `cargo run --example audit_metadata`

use embedded_sec_ble_gatt_audit::{
    audit, Characteristic, Findings, Policy, Properties, SecurityRequirement, Uuid,
};

fn main() {
    // All UUIDs below are synthetic; the policy, not this crate, decides what
    // is sensitive or needs review.
    let service = Uuid::Uuid128(0x0000_CC00_0000_4000_8000_0000_0000_0003);
    let config = Uuid::Uuid128(0x0000_CC01_0000_4000_8000_0000_0000_0003);
    let update_service = Uuid::Uuid16(0xFFF2);

    let sensitive = [config];
    let review = [update_service];
    let policy = Policy::new()
        .with_sensitive_characteristics(&sensitive)
        .with_review_services(&review);

    let chars = [
        Characteristic::new(
            service,
            config,
            Properties::from_bits(Properties::READ | Properties::WRITE_WITHOUT_RESPONSE),
        )
        .with_handle(0x000E)
        .with_read(SecurityRequirement::new().with_encryption(true).with_min_key_size(7)),
        Characteristic::new(update_service, Uuid::Uuid16(0xFFF3), Properties::from_bits(Properties::WRITE)),
    ];

    let mut findings = Findings::<16>::new();
    let summary = audit(&[service, update_service], &chars, &policy, &mut findings);
    for f in findings.as_slice() {
        println!("{f}");
    }
    println!("{summary:?}");
}
