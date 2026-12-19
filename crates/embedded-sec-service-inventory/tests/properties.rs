//! Property tests: arbitrary observation sequences never panic, ordering and
//! time invariants hold, and export output stays single-line ASCII JSON.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::string::String;

use embedded_sec_service_inventory::{
    diff, write_json_string, write_jsonl, AuthorizationRef, DiffEntry, DiffKind, ExportOptions,
    Inventory, Observation, PortState, ServiceKey, SourceId, Transport,
};
use proptest::prelude::*;

fn arb_key() -> impl Strategy<Value = ServiceKey> {
    (any::<bool>(), 0u8..4, any::<bool>(), 1u16..6).prop_map(|(v6, host, udp, port)| {
        let addr = if v6 {
            IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, u16::from(host)))
        } else {
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, host))
        };
        let transport = if udp { Transport::Udp } else { Transport::Tcp };
        ServiceKey::new(addr, transport, port).expect("port range starts at 1")
    })
}

fn arb_state() -> impl Strategy<Value = PortState> {
    prop_oneof![
        Just(PortState::Open),
        Just(PortState::Closed),
        Just(PortState::Filtered),
        Just(PortState::Unknown),
    ]
}

fn arb_obs() -> impl Strategy<Value = Observation> {
    (
        arb_key(),
        arb_state(),
        0u64..50,
        proptest::option::of(proptest::collection::vec(any::<u8>(), 0..100)),
        proptest::option::of(any::<bool>()),
    )
        .prop_map(|(key, state, t, banner, tls)| {
            let auth = AuthorizationRef::new("ENG-P").expect("valid");
            let mut o = Observation::new(key, state, auth, t, SourceId(0));
            if let Some(b) = banner {
                o = o.with_banner(&b);
            }
            if let Some(v) = tls {
                o = o.with_tls(v);
            }
            o
        })
}

proptest! {
    #[test]
    fn observe_sequences_keep_invariants(seq in proptest::collection::vec(arb_obs(), 0..64)) {
        let mut inv: Inventory<16> = Inventory::new();
        for o in &seq {
            let _ = inv.observe(o);
        }
        prop_assert!(inv.len() <= 16);
        let mut prev: Option<ServiceKey> = None;
        for r in inv.iter() {
            prop_assert!(r.first_seen() <= r.last_seen());
            if let Some(p) = prev {
                prop_assert!(p < *r.key());
            }
            prev = Some(*r.key());
        }
        prop_assert_eq!(inv.iter().count(), inv.len());
    }

    #[test]
    fn export_is_single_line_ascii(seq in proptest::collection::vec(arb_obs(), 0..32)) {
        let mut inv: Inventory<8> = Inventory::new();
        for o in &seq {
            let _ = inv.observe(o);
        }
        let mut out = String::new();
        let n = write_jsonl(&mut out, &inv, &ExportOptions::new()).unwrap();
        prop_assert_eq!(n, inv.len());
        prop_assert_eq!(out.matches('\n').count(), n);
        prop_assert!(out.is_ascii());
    }

    #[test]
    fn json_string_never_contains_raw_controls(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let mut out = String::new();
        write_json_string(&mut out, &bytes).unwrap();
        prop_assert!(out.is_ascii());
        prop_assert!(!out.bytes().any(|b| b < 0x20 || b == 0x7f));
        prop_assert!(out.starts_with('"') && out.ends_with('"'));
    }

    #[test]
    fn diff_of_self_is_identical(seq in proptest::collection::vec(arb_obs(), 0..32)) {
        let mut inv: Inventory<8> = Inventory::new();
        for o in &seq {
            let _ = inv.observe(o);
        }
        let mut out = [DiffEntry { key: ServiceKey::new(IpAddr::V4(Ipv4Addr::LOCALHOST), Transport::Tcp, 1).unwrap(), kind: DiffKind::Added }; 4];
        let s = diff(&inv, &inv, &mut out);
        prop_assert!(s.is_identical());
        prop_assert_eq!(s.written, 0);
    }
}
