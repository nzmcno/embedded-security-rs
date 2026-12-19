//! Integration tests through the public API only. Synthetic data:
//! RFC 5737 / RFC 3849 documentation addresses, made-up engagement ids.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::string::String;

use embedded_sec_service_inventory::{
    diff, write_jsonl, AddressRedaction, AuthorizationRef, ChangeSet, DiffEntry, DiffKind, Error,
    ExportOptions, Inventory, Observation, ObserveOutcome, PortState, ProtocolLabel, Query,
    ServiceKey, SourceId, Transport, MAX_BANNER_LEN,
};

fn auth() -> AuthorizationRef {
    AuthorizationRef::new("ENG-2026-001").expect("valid synthetic reference")
}

fn tcp(a: Ipv4Addr, port: u16) -> ServiceKey {
    ServiceKey::new(IpAddr::V4(a), Transport::Tcp, port).expect("non-zero port")
}

#[test]
fn missing_authorization_is_a_typed_error() {
    assert_eq!(AuthorizationRef::new(""), Err(Error::MissingAuthorization));
    assert_eq!(
        Error::MissingAuthorization.to_string(),
        "missing authorization reference"
    );
}

#[test]
fn end_to_end_observe_merge_query_export() {
    let host = Ipv4Addr::new(192, 0, 2, 10);
    let mut inv: Inventory<8> = Inventory::with_scope(auth());

    let first = Observation::new(tcp(host, 443), PortState::Open, auth(), 100, SourceId(1))
        .with_protocol(ProtocolLabel::new("https").unwrap())
        .with_tls(true);
    assert_eq!(inv.observe(&first), Ok(ObserveOutcome::Inserted));

    let second = Observation::new(tcp(host, 443), PortState::Open, auth(), 200, SourceId(2))
        .with_product(b"synthetic-httpd")
        .with_version(b"2.4");
    match inv.observe(&second) {
        Ok(ObserveOutcome::Updated(c)) => {
            assert!(c.contains(ChangeSet::PRODUCT));
            assert!(c.contains(ChangeSet::VERSION));
            assert!(!c.contains(ChangeSet::TLS));
            assert!(!c.contains(ChangeSet::STATE));
        }
        other => panic!("unexpected outcome {other:?}"),
    }

    let rec = inv.get(&tcp(host, 443)).expect("record present");
    assert_eq!(rec.first_seen(), 100);
    assert_eq!(rec.last_seen(), 200);
    assert_eq!(rec.tls(), Some(true));
    assert_eq!(rec.protocol().map(|p| p.as_str()), Some("https"));
    assert_eq!(rec.product().map(|p| p.as_bytes()), Some(&b"synthetic-httpd"[..]));
    assert_eq!(rec.change_count(), 1);

    let q = Query {
        protocol: Some("HTTPS"),
        ..Query::default()
    };
    assert_eq!(inv.query(q).count(), 1);

    let mut out = String::new();
    let lines = write_jsonl(
        &mut out,
        &inv,
        &ExportOptions::new().with_address(AddressRedaction::Prefix {
            v4_bits: 16,
            v6_bits: 32,
        }),
    )
    .unwrap();
    assert_eq!(lines, 1);
    assert!(out.starts_with("{\"addr\":\"192.0.0.0/16\",\"transport\":\"tcp\",\"port\":443,"));
    assert!(out.ends_with("\"changes\":1}\n"));
}

#[test]
fn long_hostile_banner_is_truncated_and_escaped() {
    let mut banner = [b'A'; MAX_BANNER_LEN + 10];
    banner[0] = b'"';
    banner[1] = 0x1b; // ESC
    banner[2] = 0xff;
    let key = tcp(Ipv4Addr::new(192, 0, 2, 20), 23);
    let obs = Observation::new(key, PortState::Open, auth(), 1, SourceId(0)).with_banner(&banner);
    let mut inv: Inventory<1> = Inventory::new();
    inv.observe(&obs).unwrap();
    let rec = inv.get(&key).unwrap();
    let b = rec.banner().unwrap();
    assert_eq!(b.len(), MAX_BANNER_LEN);
    assert!(b.is_truncated());

    let mut out = String::new();
    write_jsonl(&mut out, &inv, &ExportOptions::default()).unwrap();
    assert!(out.contains("\"banner\":\"\\\"\\u001b\\u00ffAAA"));
    assert!(out.contains("\"banner_truncated\":true"));
    // Exactly one line, no raw control bytes leaked.
    assert_eq!(out.matches('\n').count(), 1);
    assert!(!out.bytes().any(|b| b < 0x20 && b != b'\n'));
    assert!(out.is_ascii());
}

#[test]
fn diff_between_snapshots() {
    let a = Ipv4Addr::new(192, 0, 2, 1);
    let v6 = ServiceKey::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x53)),
        Transport::Udp,
        53,
    )
    .unwrap();

    let mut monday: Inventory<4> = Inventory::new();
    let mut tuesday: Inventory<4> = Inventory::new();
    monday
        .observe(&Observation::new(tcp(a, 22), PortState::Open, auth(), 1, SourceId(1)))
        .unwrap();
    monday
        .observe(&Observation::new(v6, PortState::Open, auth(), 1, SourceId(1)))
        .unwrap();
    tuesday
        .observe(&Observation::new(tcp(a, 22), PortState::Filtered, auth(), 2, SourceId(1)))
        .unwrap();
    tuesday
        .observe(&Observation::new(tcp(a, 8080), PortState::Open, auth(), 2, SourceId(1)))
        .unwrap();

    let mut out = [DiffEntry {
        key: tcp(a, 1),
        kind: DiffKind::Added,
    }; 8];
    let s = diff(&monday, &tuesday, &mut out);
    assert_eq!((s.added, s.removed, s.changed), (1, 1, 1));
    assert_eq!(s.written, 3);
    // Key order: 192.0.2.1/tcp/22, 192.0.2.1/tcp/8080, then the IPv6 key.
    assert_eq!(out[0].key, tcp(a, 22));
    assert_eq!(out[0].kind, DiffKind::Changed(ChangeSet::STATE));
    assert_eq!(out[1].key, tcp(a, 8080));
    assert_eq!(out[1].kind, DiffKind::Added);
    assert_eq!(out[2].key, v6);
    assert_eq!(out[2].kind, DiffKind::Removed);
}

#[test]
fn capacity_exhaustion_leaves_inventory_intact() {
    let mut inv: Inventory<3> = Inventory::new();
    for p in 1..=3u16 {
        let o = Observation::new(tcp(Ipv4Addr::new(192, 0, 2, 1), p), PortState::Open, auth(), 1, SourceId(0));
        assert_eq!(inv.observe(&o), Ok(ObserveOutcome::Inserted));
    }
    let extra = Observation::new(tcp(Ipv4Addr::new(192, 0, 2, 1), 4), PortState::Open, auth(), 1, SourceId(0));
    assert_eq!(inv.observe(&extra), Err(Error::CapacityExhausted));
    assert_eq!(inv.len(), 3);
    assert_eq!(inv.capacity(), 3);
    assert!(inv.iter().all(|r| r.key().port() <= 3));
}
