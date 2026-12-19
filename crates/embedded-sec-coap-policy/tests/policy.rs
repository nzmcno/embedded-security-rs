//! Policy assessment and monitor tests through the public API. Synthetic data only.

mod common;

use common::{message, opt, ACK, CON, NON};
use embedded_sec_coap_policy::{
    assess_message, parse_message, CoapMonitor, CoapPolicy, FindingKind, Findings, MessageContext,
    Severity,
};

const GET: u8 = 0x01;
const PUT: u8 = 0x03;
const CONTENT: u8 = 0x45;

fn assess(bytes: &[u8], multicast: bool, policy: &CoapPolicy<'_>) -> Findings<16> {
    let msg = parse_message(bytes).expect("parses");
    let mut f = Findings::new();
    assess_message(&msg, &MessageContext::new(multicast), policy, &mut f);
    f
}

#[test]
fn missing_oscore() {
    let policy = CoapPolicy::new().with_required_oscore(true);
    let plain = message(CON, GET, 1, &[1], &[opt(11, b"cfg")], &[]);
    let f = assess(&plain, false, &policy);
    assert!(f.contains(FindingKind::MissingOscore));
    assert_eq!(f.max_severity(), Some(Severity::High));

    // OSCORE option (9) present: flag byte 0x09 (synthetic, not real crypto material).
    let protected = message(CON, 0x02, 2, &[1], &[opt(9, &[0x09, 0x01])], b"\x00");
    assert!(!assess(&protected, false, &policy).contains(FindingKind::MissingOscore));

    // Empty ACK is exempt.
    let ack = message(ACK, 0x00, 1, &[], &[], &[]);
    assert!(assess(&ack, false, &policy).is_empty());

    // Not required: nothing.
    assert!(assess(&plain, false, &CoapPolicy::new()).is_empty());
}

#[test]
fn proxy_requests_reported_once() {
    let bytes = message(
        CON,
        GET,
        1,
        &[],
        &[opt(35, b"coap://proxy.example/x"), opt(39, b"coap")],
        &[],
    );
    let f = assess(&bytes, false, &CoapPolicy::new());
    assert_eq!(f.iter().filter(|x| x.kind == FindingKind::ProxyRequest).count(), 1);

    let mut quiet = CoapPolicy::new();
    quiet.flag_proxy_requests = false;
    assert!(assess(&bytes, false, &quiet).is_empty());
}

#[test]
fn uri_host_mismatch() {
    let policy = CoapPolicy::new().with_expected_uri_host("sensor-1.example");
    let other = message(CON, GET, 1, &[], &[opt(3, b"other.example")], &[]);
    assert!(assess(&other, false, &policy).contains(FindingKind::UriHostMismatch));
    let same_case_insensitive = message(CON, GET, 1, &[], &[opt(3, b"SENSOR-1.example")], &[]);
    assert!(assess(&same_case_insensitive, false, &policy).is_empty());
    // No Uri-Host option: nothing to compare.
    let none = message(CON, GET, 1, &[], &[opt(11, b"a")], &[]);
    assert!(assess(&none, false, &policy).is_empty());
}

#[test]
fn confirmable_multicast_request() {
    let con = message(CON, GET, 1, &[], &[opt(11, b".well-known"), opt(11, b"core")], &[]);
    assert!(assess(&con, true, &CoapPolicy::new()).contains(FindingKind::ConfirmableMulticastRequest));
    // Same request unicast: fine.
    assert!(assess(&con, false, &CoapPolicy::new()).is_empty());
    // NON multicast request: fine.
    let non = message(NON, GET, 1, &[], &[opt(11, b"core")], &[]);
    assert!(assess(&non, true, &CoapPolicy::new()).is_empty());
}

#[test]
fn block_size_limits() {
    let mut policy = CoapPolicy::new();
    policy.max_block_size = Some(512);
    // Block2 0x06: NUM 0, M 0, SZX 6 => 1024 bytes > 512.
    let big = message(ACK, CONTENT, 1, &[], &[opt(23, &[0x06])], b"x");
    assert!(assess(&big, false, &policy)
        .contains(FindingKind::BlockSizeExceedsLimit { number: 23, size: 1024 }));
    // Block2 0x05: SZX 5 => 512: at the limit.
    let ok = message(ACK, CONTENT, 1, &[], &[opt(23, &[0x05])], b"x");
    assert!(assess(&ok, false, &policy).is_empty());
    // SZX 7 has no size: no policy finding (validation reports it).
    let reserved = message(ACK, CONTENT, 1, &[], &[opt(23, &[0x07])], b"x");
    assert!(assess(&reserved, false, &policy).is_empty());
}

#[test]
fn transfer_size_limits() {
    let mut policy = CoapPolicy::new();
    policy.max_transfer_size = Some(4_096);
    // Size1 = 0x2000 (8192) announced in a PUT.
    let size1 = message(CON, PUT, 1, &[], &[opt(60, &[0x20, 0x00])], b"x");
    assert!(assess(&size1, false, &policy)
        .contains(FindingKind::TransferSizeExceedsLimit { number: 60, size: 8_192 }));
    // Block1 value 0x0434: NUM 0x43 (67), M 0, SZX 4 (256 bytes):
    // end offset = 67 * 256 + 256 = 17_408 > 4_096.
    let block1 = message(CON, PUT, 1, &[], &[opt(27, &[0x04, 0x34])], b"x");
    assert!(assess(&block1, false, &policy)
        .contains(FindingKind::TransferSizeExceedsLimit { number: 27, size: 17_408 }));
    // Block1 NUM 15, SZX 4: end = 15 * 256 + 256 = 4_096 = limit, fine.
    let block1_ok = message(CON, PUT, 1, &[], &[opt(27, &[0xF4])], b"x");
    assert!(assess(&block1_ok, false, &policy).is_empty());
}

#[test]
fn monitor_counts_and_observe_limit() {
    let mut policy = CoapPolicy::new();
    policy.max_observe_registrations = Some(1);
    let ctx = MessageContext::default();
    let mut monitor = CoapMonitor::new();
    let mut findings: Findings<8> = Findings::new();

    let register_a = message(CON, GET, 1, &[0xA], &[opt(6, &[]), opt(11, b"a")], &[]);
    let register_b = message(CON, GET, 2, &[0xB], &[opt(6, &[]), opt(11, b"b")], &[]);
    let notification = message(NON, CONTENT, 3, &[0xA], &[opt(6, &[0x05])], b"21");
    monitor.inspect(&register_a, &ctx, &policy, &mut findings).unwrap();
    monitor.inspect(&notification, &ctx, &policy, &mut findings).unwrap();
    monitor.inspect(&register_b, &ctx, &policy, &mut findings).unwrap();
    assert!(monitor.inspect(&[0x40], &ctx, &policy, &mut findings).is_err());

    assert_eq!(monitor.active_observations(), 2);
    assert!(findings.contains(FindingKind::ObserveRegistrationLimitExceeded { active: 2 }));
    let c = monitor.counters();
    assert_eq!(c.messages, 4);
    assert_eq!(c.malformed, 1);
    assert_eq!(c.requests, 2);
    assert_eq!(c.responses, 1);
    assert_eq!(c.non_confirmable, 1);
    assert_eq!(c.observe_registrations, 2);
}

#[test]
fn findings_overflow_counted() {
    // 6 non-repeatable Uri-Host + expected host mismatch: many findings, tiny buffer.
    let policy = CoapPolicy::new().with_expected_uri_host("h");
    let opts: Vec<_> = (0..6).map(|_| opt(3, b"x")).collect();
    let bytes = message(CON, GET, 1, &[], &opts, &[]);
    let msg = parse_message(&bytes).unwrap();
    let mut small: Findings<2> = Findings::new();
    let produced = assess_message(&msg, &MessageContext::default(), &policy, &mut small);
    assert_eq!(produced, 6);
    assert_eq!(small.len(), 2);
    assert_eq!(small.dropped(), 4);
}
