//! Property tests: arbitrary metadata and policies never panic and summaries
//! are consistent.

use embedded_sec_ble_gatt_audit::{
    audit, Characteristic, Findings, Policy, Properties, SecurityRequirement, Uuid,
};
use proptest::prelude::*;

fn uuid(small: bool, v: u128) -> Uuid {
    if small {
        Uuid::Uuid16(v as u16)
    } else {
        Uuid::Uuid128(v)
    }
}

fn req(bits: u8, key: Option<u8>) -> SecurityRequirement {
    let r = SecurityRequirement::new()
        .with_encryption(bits & 1 != 0)
        .with_authentication(bits & 2 != 0)
        .with_authorization(bits & 4 != 0);
    match key {
        Some(k) => r.with_min_key_size(k),
        None => r,
    }
}

proptest! {
    #[test]
    fn audit_never_panics(
        raw in proptest::collection::vec(
            (any::<bool>(), 0u128..4, any::<u8>(), any::<u8>(), proptest::option::of(any::<u8>()),
             any::<u8>(), proptest::option::of(any::<u8>()), proptest::option::of(any::<u16>())),
            0..40,
        ),
        min_key in any::<u8>(),
        flags in any::<u8>(),
    ) {
        let sensitive = [Uuid::Uuid16(0), Uuid::Uuid128(1)];
        let review = [Uuid::Uuid16(2)];
        let mut policy = Policy::new()
            .with_sensitive_characteristics(&sensitive)
            .with_sensitive_services(&review)
            .with_review_services(&review)
            .with_min_key_size(min_key);
        policy.require_authentication_for_sensitive = flags & 1 != 0;
        policy.require_authorization_for_sensitive = flags & 2 != 0;
        policy.flag_write_without_response_on_sensitive = flags & 4 != 0;
        policy.flag_broadcast_on_sensitive = flags & 8 != 0;
        policy.flag_unencrypted_writes = flags & 16 != 0;

        let mut chars = std::vec::Vec::new();
        let mut services = std::vec::Vec::new();
        for (small, v, props, rbits, rkey, wbits, wkey, handle) in raw {
            let u = uuid(small, v);
            services.push(u);
            let mut c = Characteristic::new(u, uuid(!small, v), Properties::from_bits(props))
                .with_read(req(rbits, rkey))
                .with_write(req(wbits, wkey));
            if let Some(h) = handle {
                c = c.with_handle(h);
            }
            chars.push(c);
        }
        let mut out = Findings::<8>::new();
        let s = audit(&services, &chars, &policy, &mut out);
        prop_assert_eq!(s.emitted, out.len() + s.dropped);
        prop_assert_eq!(s.dropped as u32, out.dropped());
        prop_assert!(out.len() <= 8);
    }
}
