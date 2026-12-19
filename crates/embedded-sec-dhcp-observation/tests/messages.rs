//! Integration tests over the public API with synthetic DHCPv4 messages.
//! Addresses come from RFC 5737 documentation ranges; the client MAC
//! 02:00:00:00:00:01 is locally administered.

use embedded_sec_dhcp_observation::{
    analyze, analyze_segment, Error, Field, FindingKind, Limits, Message, MessageType, Op, Policy,
    Report, ServerTable, Severity, INFINITE_LEASE, MAGIC_COOKIE,
};
use std::net::Ipv4Addr;

const SERVER: [u8; 4] = [192, 0, 2, 1];
const ROGUE: [u8; 4] = [198, 51, 100, 66];
const DNS: [u8; 4] = [192, 0, 2, 53];
const ALLOWED_SERVERS: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 0, 2, 1)];
const ALLOWED_DNS: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 0, 2, 53)];

/// Offsets from RFC 2131 §2 Figure 1.
const SNAME: usize = 44;
const FILE: usize = 108;

/// 240-octet header + cookie: op, htype=1 (Ethernet), hlen=6, xid=0x0BADF00D,
/// chaddr=02:00:00:00:00:01, yiaddr as given.
fn base(op: u8, yiaddr: [u8; 4]) -> Vec<u8> {
    let mut m = vec![0u8; 240];
    m[0] = op;
    m[1] = 1;
    m[2] = 6;
    m[4..8].copy_from_slice(&0x0BAD_F00Du32.to_be_bytes());
    m[16..20].copy_from_slice(&yiaddr);
    m[28..34].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    m[236..240].copy_from_slice(&MAGIC_COOKIE);
    m
}

/// Appends one option: code, length, data.
fn opt(m: &mut Vec<u8>, code: u8, data: &[u8]) {
    m.push(code);
    m.push(u8::try_from(data.len()).unwrap());
    m.extend_from_slice(data);
}

fn secs(v: u32) -> [u8; 4] {
    v.to_be_bytes()
}

/// A well-formed OFFER of 192.0.2.10/24 from 192.0.2.1 with lease 3600,
/// T1 1800, T2 3150, router 192.0.2.1 and DNS 192.0.2.53.
fn good_offer() -> Vec<u8> {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[2]); // DHCPOFFER
    opt(&mut m, 54, &SERVER);
    opt(&mut m, 51, &secs(3600));
    opt(&mut m, 58, &secs(1800));
    opt(&mut m, 59, &secs(3150));
    opt(&mut m, 1, &[255, 255, 255, 0]);
    opt(&mut m, 3, &SERVER);
    opt(&mut m, 6, &DNS);
    m.push(255); // End
    m
}

fn strict_policy() -> Policy<'static> {
    let mut p = Policy::default();
    p.allowed_servers = &ALLOWED_SERVERS;
    p.allowed_dns = &ALLOWED_DNS;
    p
}

fn kinds<const N: usize>(r: &Report<N>) -> Vec<FindingKind> {
    r.findings().map(|f| f.kind).collect()
}

/// Builds an OFFER like `good_offer` but with custom lease timers.
fn offer_with_timers(lease: u32, t1: Option<u32>, t2: Option<u32>) -> Vec<u8> {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 54, &SERVER);
    opt(&mut m, 51, &secs(lease));
    if let Some(t1) = t1 {
        opt(&mut m, 58, &secs(t1));
    }
    if let Some(t2) = t2 {
        opt(&mut m, 59, &secs(t2));
    }
    m.push(255);
    m
}

#[test]
fn good_offer_has_no_findings() {
    let m = good_offer();
    let r = analyze::<16>(&m, &strict_policy());
    assert!(r.is_empty(), "{:?}", kinds(&r));
    assert!(r.is_well_formed());
    assert_eq!(r.message_type(), Some(MessageType::Offer));
    assert_eq!(r.server_id(), Some(Ipv4Addr::from(SERVER)));
    assert_eq!(r.xid(), Some(0x0BAD_F00D));

    let msg = Message::parse(&m, Limits::default()).unwrap();
    assert_eq!(msg.op(), Op::BootReply);
    let s = msg.summary().unwrap();
    assert_eq!(s.lease_time, Some(3600));
    assert_eq!(s.renewal_t1, Some(1800));
    assert_eq!(s.rebinding_t2, Some(3150));
    assert_eq!(s.subnet_mask, Some(Ipv4Addr::new(255, 255, 255, 0)));
    assert_eq!(s.routers.and_then(|r| r.first()), Some(Ipv4Addr::from(SERVER)));
    assert_eq!(s.option_count, 8);
}

#[test]
fn missing_message_type() {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 54, &SERVER);
    m.push(255);
    let r = analyze::<8>(&m, &Policy::default());
    assert_eq!(kinds(&r), vec![FindingKind::MissingMessageType]);
}

#[test]
fn timer_inconsistencies() {
    let r = analyze::<8>(&offer_with_timers(3600, Some(3150), Some(3150)), &Policy::default());
    assert!(r.any(|k| *k == FindingKind::RenewalNotBeforeRebinding { t1: 3150, t2: 3150 }));

    let r = analyze::<8>(&offer_with_timers(3600, Some(1800), Some(3600)), &Policy::default());
    assert!(r.any(|k| *k == FindingKind::RebindingNotBeforeLease { t2: 3600, lease: 3600 }));
    assert!(!r.any(|k| matches!(k, FindingKind::RenewalNotBeforeRebinding { .. })));
}

#[test]
fn lease_length_policy() {
    let r = analyze::<8>(&offer_with_timers(60, None, None), &Policy::default());
    assert!(r.any(|k| *k == FindingKind::LeaseTooShort { secs: 60 }));

    let r = analyze::<8>(&offer_with_timers(INFINITE_LEASE, None, None), &Policy::default());
    assert!(r.any(|k| *k == FindingKind::LeaseTooLong { secs: INFINITE_LEASE }));

    let mut p = Policy::default();
    p.min_lease_secs = 30;
    let r = analyze::<8>(&offer_with_timers(60, None, None), &p);
    assert!(!r.any(|k| matches!(k, FindingKind::LeaseTooShort { .. })));
}

#[test]
fn non_contiguous_mask() {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[5]); // DHCPACK
    opt(&mut m, 54, &SERVER);
    opt(&mut m, 51, &secs(3600));
    opt(&mut m, 1, &[255, 0, 255, 0]);
    m.push(255);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::NonContiguousSubnetMask(Ipv4Addr::new(255, 0, 255, 0))));
}

#[test]
fn router_outside_subnet() {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 54, &SERVER);
    opt(&mut m, 51, &secs(3600));
    opt(&mut m, 1, &[255, 255, 255, 0]);
    opt(&mut m, 3, &[198, 51, 100, 1, 192, 0, 2, 1]); // first router outside, second inside
    m.push(255);
    let r = analyze::<8>(&m, &Policy::default());
    let outside: Vec<_> = r
        .findings()
        .filter(|f| matches!(f.kind, FindingKind::RouterOutsideSubnet(_)))
        .collect();
    assert_eq!(outside.len(), 1);
    assert_eq!(outside[0].kind, FindingKind::RouterOutsideSubnet(Ipv4Addr::new(198, 51, 100, 1)));
}

#[test]
fn network_and_broadcast_offers() {
    for (yi, expected) in [
        ([192, 0, 2, 0], FindingKind::OfferedNetworkAddress(Ipv4Addr::new(192, 0, 2, 0))),
        ([192, 0, 2, 255], FindingKind::OfferedBroadcastAddress(Ipv4Addr::new(192, 0, 2, 255))),
    ] {
        let mut m = base(2, yi);
        opt(&mut m, 53, &[2]);
        opt(&mut m, 54, &SERVER);
        opt(&mut m, 51, &secs(3600));
        opt(&mut m, 1, &[255, 255, 255, 0]);
        m.push(255);
        let r = analyze::<8>(&m, &Policy::default());
        assert!(r.any(|k| *k == expected), "{:?}", kinds(&r));
    }
    // /31 (RFC 3021): both addresses usable, no finding.
    let mut m = base(2, [192, 0, 2, 0]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 54, &SERVER);
    opt(&mut m, 51, &secs(3600));
    opt(&mut m, 1, &[255, 255, 255, 254]);
    m.push(255);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(!r.any(|k| matches!(k, FindingKind::OfferedNetworkAddress(_))));
}

#[test]
fn unexpected_server_and_dns() {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 54, &ROGUE);
    opt(&mut m, 51, &secs(3600));
    opt(&mut m, 6, &[203, 0, 113, 53]);
    m.push(255);
    let r = analyze::<8>(&m, &strict_policy());
    let f = r
        .findings()
        .find(|f| matches!(f.kind, FindingKind::UnexpectedServer(_)))
        .unwrap();
    assert_eq!(f.kind, FindingKind::UnexpectedServer(Ipv4Addr::from(ROGUE)));
    assert_eq!(f.severity, Severity::High);
    assert!(r.any(|k| *k == FindingKind::DnsServerNotAllowed(Ipv4Addr::new(203, 0, 113, 53))));

    // Empty allowlists disable both checks.
    let r = analyze::<8>(&m, &Policy::default());
    assert!(!r.any(|k| matches!(k, FindingKind::UnexpectedServer(_) | FindingKind::DnsServerNotAllowed(_))));
}

#[test]
fn multiple_servers_same_transaction() {
    let mut table = ServerTable::<4>::new();
    let p = Policy::default();
    let first = good_offer();
    let r = analyze_segment::<8, 4>(&first, &p, &mut table, 1_000);
    assert!(r.is_empty(), "{:?}", kinds(&r));

    // Same xid, different server identifier, 200 ms later.
    let mut second = base(2, [192, 0, 2, 20]);
    opt(&mut second, 53, &[2]);
    opt(&mut second, 54, &ROGUE);
    opt(&mut second, 51, &secs(3600));
    second.push(255);
    let r = analyze_segment::<8, 4>(&second, &p, &mut table, 1_200);
    assert!(r.any(|k| *k
        == FindingKind::ConflictingServersForTransaction {
            xid: 0x0BAD_F00D,
            first: Ipv4Addr::from(SERVER),
            second: Ipv4Addr::from(ROGUE),
        }));
    assert!(r.any(|k| *k == FindingKind::MultipleServers { count: 2 }));
    assert_eq!(table.len(), 2);

    // Repeating the second server does not report MultipleServers again.
    let r = analyze_segment::<8, 4>(&second, &p, &mut table, 1_300);
    assert!(!r.any(|k| matches!(k, FindingKind::MultipleServers { .. })));
}

#[test]
fn server_table_full_is_reported() {
    let mut table = ServerTable::<1>::new();
    let p = Policy::default();
    let _ = analyze_segment::<8, 1>(&good_offer(), &p, &mut table, 0);
    let mut other = base(2, [192, 0, 2, 20]);
    opt(&mut other, 53, &[2]);
    opt(&mut other, 54, &ROGUE);
    opt(&mut other, 51, &secs(3600));
    other[4] = 0x01; // different xid
    other.push(255);
    let r = analyze_segment::<8, 1>(&other, &p, &mut table, 60_000);
    assert!(r.any(|k| *k == FindingKind::ServerTableFull));
}

#[test]
fn option_overload_file_and_sname() {
    // options: msg type OFFER, overload = 3 (both), End
    // file   : server id 192.0.2.1, End
    // sname  : lease 3600, End
    let mut m = base(2, [192, 0, 2, 10]);
    m[FILE..FILE + 7].copy_from_slice(&[54, 4, 192, 0, 2, 1, 255]);
    m[SNAME..SNAME + 7].copy_from_slice(&[51, 4, 0, 0, 0x0E, 0x10, 255]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 52, &[3]);
    m.push(255);
    let msg = Message::parse(&m, Limits::default()).unwrap();
    let fields: Vec<(u8, Field)> = msg.options().map(|o| o.map(|o| (o.code, o.field)).unwrap()).collect();
    assert_eq!(fields, vec![(53, Field::Options), (52, Field::Options), (54, Field::File), (51, Field::Sname)]);
    let s = msg.summary().unwrap();
    assert_eq!(s.server_id, Some(Ipv4Addr::from(SERVER)));
    assert_eq!(s.lease_time, Some(3600));
    assert_eq!(s.overload, Some(3));
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.is_empty(), "{:?}", kinds(&r));
}

#[test]
fn overloaded_field_without_end() {
    // overload = 1 (file), file holds one option and no End (rest is zeros = Pad).
    let mut m = base(2, [192, 0, 2, 10]);
    m[FILE..FILE + 6].copy_from_slice(&[54, 4, 192, 0, 2, 1]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 52, &[1]);
    opt(&mut m, 51, &secs(3600));
    m.push(255);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::MissingEnd { field: Field::File }));
    assert!(!r.any(|k| *k == FindingKind::MissingEnd { field: Field::Options }));
}

#[test]
fn invalid_overload_value() {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[2]);
    opt(&mut m, 52, &[7]);
    m.push(255);
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k
        == FindingKind::InvalidOption {
            code: 52,
            error: Error::InvalidOverload
        }));
}

#[test]
fn truncated_option_and_bad_cookie() {
    let mut m = base(2, [192, 0, 2, 10]);
    opt(&mut m, 53, &[2]);
    m.extend_from_slice(&[54, 4, 192, 0]); // server id cut short
    let r = analyze::<8>(&m, &Policy::default());
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::OptionTruncated)));
    assert!(!r.is_well_formed());

    let mut m = good_offer();
    m[236] = 0;
    let r = analyze::<8>(&m, &Policy::default());
    assert_eq!(kinds(&r), vec![FindingKind::Malformed(Error::BadMagicCookie)]);

    let r = analyze::<8>(&good_offer()[..239], &Policy::default());
    assert_eq!(kinds(&r), vec![FindingKind::Malformed(Error::Truncated)]);
}

#[test]
fn header_and_option_hygiene() {
    let mut m = base(1, [0, 0, 0, 0]); // BOOTREQUEST
    m[2] = 17; // hlen > 16
    m[10] = 0x80;
    m[11] = 0x01; // reserved flag bit
    opt(&mut m, 53, &[2]); // OFFER sent as BOOTREQUEST -> op mismatch
    opt(&mut m, 53, &[2]); // duplicate
    opt(&mut m, 61, &[1]); // client id too short
    m.push(255);
    m.push(0x42); // data after End
    let r = analyze::<16>(&m, &Policy::default());
    let k = kinds(&r);
    assert!(k.contains(&FindingKind::HardwareAddressLength(17)));
    assert!(k.contains(&FindingKind::ReservedFlags(0x8001)));
    assert!(k.contains(&FindingKind::OpMismatch {
        op: Op::BootRequest,
        message_type: MessageType::Offer
    }));
    assert!(k.contains(&FindingKind::DuplicateOption { code: 53 }));
    assert!(k.contains(&FindingKind::InvalidOption {
        code: 61,
        error: Error::InvalidOptionLength
    }));
    assert!(k.contains(&FindingKind::DataAfterEnd { field: Field::Options }));
    assert!(k.contains(&FindingKind::MissingServerId));
}

#[test]
fn client_messages_skip_server_checks() {
    // DHCPDISCOVER from the client: no server id expected.
    let mut m = base(1, [0, 0, 0, 0]);
    opt(&mut m, 53, &[1]);
    opt(&mut m, 55, &[1, 3, 6, 15, 51, 58, 59]);
    opt(&mut m, 61, &[1, 0x02, 0, 0, 0, 0, 0x01]);
    m.push(255);
    let r = analyze::<8>(&m, &strict_policy());
    assert!(r.is_empty(), "{:?}", kinds(&r));
    let mut table = ServerTable::<2>::new();
    let _ = analyze_segment::<8, 2>(&m, &strict_policy(), &mut table, 0);
    assert!(table.is_empty());
}

#[test]
fn option_count_limit() {
    let mut m = good_offer();
    let mut limits = Limits::default();
    limits.max_options = 3;
    let mut p = Policy::default();
    p.limits = limits;
    let r = analyze::<8>(&m, &p);
    assert!(r.any(|k| *k == FindingKind::Malformed(Error::TooManyOptions)));
    m.truncate(240);
    let r = analyze::<8>(&m, &p);
    assert!(r.any(|k| *k == FindingKind::MissingEnd { field: Field::Options }));
}
