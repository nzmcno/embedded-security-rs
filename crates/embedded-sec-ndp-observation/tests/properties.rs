//! Property tests: parsers, decoders, validation and the monitor never
//! panic and respect their bounds on arbitrary input.

mod common;

use core::net::Ipv6Addr;

use common::*;
use embedded_sec_ndp_observation::{
    icmpv6_checksum, parse_ndp, validate, verify_icmpv6_checksum, Findings, Ipv6Meta, MacAddr,
    NdOption, NdpMonitor, NdpMonitorConfig, NdpPolicy, Outcome,
};
use proptest::prelude::*;

fn addr() -> impl Strategy<Value = Ipv6Addr> {
    prop_oneof![
        Just(ROUTER),
        Just(HOST),
        Just(HOST_LL),
        Just(Ipv6Addr::UNSPECIFIED),
        Just(ALL_NODES),
        Just(HOST_SNM),
        any::<[u8; 16]>().prop_map(|o: [u8; 16]| Ipv6Addr::from(o)),
    ]
}

fn ipv6_meta() -> impl Strategy<Value = Ipv6Meta> {
    (addr(), addr(), any::<u8>(), proptest::option::of(any::<[u8; 6]>()), any::<bool>()).prop_map(
        |(source, destination, hop_limit, mac, fragmented)| Ipv6Meta {
            source,
            destination,
            hop_limit,
            link_source: mac.map(MacAddr),
            fragmented,
        },
    )
}

/// Bytes that start with an ND type more often than uniform input would.
fn nd_like() -> impl Strategy<Value = Vec<u8>> {
    (133_u8..=137, proptest::collection::vec(any::<u8>(), 0..256)).prop_map(|(t, mut rest)| {
        rest.insert(0, t);
        rest
    })
}

proptest! {
    #[test]
    fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(m) = parse_ndp(&bytes) {
            prop_assert!(bytes.len() >= m.message_type().fixed_len());
            prop_assert_eq!(m.options().count(), usize::from(m.option_count()));
            for o in m.options() {
                let _ = o.decode();
            }
        }
    }

    #[test]
    fn nd_like_inputs_decode_without_panic(bytes in nd_like(), meta in ipv6_meta()) {
        if let Ok(m) = parse_ndp(&bytes) {
            // Every option fits: 8 × length octets each, summing to the tail.
            let total: usize = m.options().map(|o| usize::from(o.length()) * 8).sum();
            prop_assert_eq!(total + m.message_type().fixed_len(), bytes.len());
            for o in m.options() {
                if let Ok(NdOption::Dnssl(d)) = o.decode() {
                    let mut buf = [0_u8; 255];
                    for name in d.names().flatten() {
                        prop_assert!(name.wire().len() <= 255);
                        let n = name.write_dotted(&mut buf);
                        prop_assert!(n.is_ok());
                    }
                }
                if let Ok(NdOption::Rdnss(r)) = o.decode() {
                    prop_assert_eq!(r.addresses().count(), r.len());
                }
            }
            let _ = validate(&m, &meta, true);
            let _ = validate(&m, &meta, false);
        }
    }

    #[test]
    fn option_decode_never_panics(t in any::<u8>(), len in 1_u8..=8, data in proptest::collection::vec(any::<u8>(), 0..64)) {
        let _ = NdOption::decode(t, len, &data);
    }

    #[test]
    fn checksum_round_trip(src in addr(), dst in addr(), input in proptest::collection::vec(any::<u8>(), 4..300)) {
        let mut bytes = input;
        let sum = icmpv6_checksum(src, dst, &bytes);
        prop_assert!(sum.is_some());
        let sum = sum.unwrap_or_default();
        bytes[2..4].copy_from_slice(&sum.to_be_bytes());
        prop_assert!(verify_icmpv6_checksum(src, dst, &bytes));
    }

    #[test]
    fn monitor_respects_bounds(
        steps in proptest::collection::vec((nd_like(), ipv6_meta(), 0_u64..5_000), 0..48),
        lenient in any::<bool>(),
    ) {
        let mut m: NdpMonitor<3, 2, 2, 2> = NdpMonitor::new(NdpMonitorConfig {
            neighbor_ttl_ms: 700,
            router_ttl_ms: 900,
            ..NdpMonitorConfig::DEFAULT
        });
        let policy = NdpPolicy { verify_checksum: !lenient, ..NdpPolicy::DEFAULT };
        let mut out: Findings<4> = Findings::new();
        let mut now = 0_u64;
        for (bytes, meta, dt) in steps {
            now = now.saturating_add(dt);
            let msg = if lenient { bytes } else { seal_or_keep(&meta, bytes) };
            let outcome = m.observe(&policy, &msg, &meta, now, &mut out);
            if let Outcome::Accepted(t) = outcome {
                prop_assert_eq!(Some(t.icmp_type()), msg.first().copied());
            }
            prop_assert!(out.len() <= 4);
            out.clear();
            prop_assert!(m.neighbors().count() <= 3);
            prop_assert!(m.routers().count() <= 2);
            prop_assert!(m.prefixes().count() <= 2);
            prop_assert!(m.dad_probes() <= 2);
            // Addresses stay unique per table.
            let ips: Vec<_> = m.neighbors().map(|b| b.ip).collect();
            for (i, a) in ips.iter().enumerate() {
                prop_assert!(!ips[i + 1..].contains(a));
            }
            let rs: Vec<_> = m.routers().map(|r| r.address).collect();
            for (i, a) in rs.iter().enumerate() {
                prop_assert!(!rs[i + 1..].contains(a));
            }
        }
        let _ = m.expire(now.saturating_add(10_000));
    }
}

fn seal_or_keep(meta: &Ipv6Meta, bytes: Vec<u8>) -> Vec<u8> {
    if bytes.len() >= 4 {
        seal(meta.source, meta.destination, &bytes)
    } else {
        bytes
    }
}
