//! Integration tests for the inventory and findings via the public API.

mod common;

use common::*;
use embedded_sec_mdns_inventory::{
    Finding, FindingKind, HostAddress, Inventory, Location, MdnsPolicy, Message,
};

fn observe<const N: usize>(
    inv: &mut Inventory<N>,
    bytes: &[u8],
    now_ms: u64,
    policy: &MdnsPolicy<'_>,
) -> Vec<Finding> {
    let msg = Message::parse(bytes).expect("synthetic message parses");
    let mut findings = Vec::new();
    inv.observe(&msg, now_ms, policy, |f| findings.push(f));
    findings
}

#[test]
fn full_announcement_creates_one_instance() {
    let mut inv: Inventory<4> = Inventory::new();
    let findings = observe(&mut inv, &printer_announcement(120), 1_000, &MdnsPolicy::new());
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    assert_eq!(inv.len(), 1);
    let e = inv.get_dotted(b"printer._ipp._tcp.local").expect("instance stored");
    assert!(e.service_type().eq_dotted(b"_ipp._tcp.local"));
    assert!(e.target().eq_dotted(b"printer-01.local"));
    assert_eq!(e.port(), Some(631));
    assert_eq!(e.addresses(), &[HostAddress::V4([192, 0, 2, 10])]);
    assert!(e.txt_hash().is_some());
    assert_eq!(e.first_seen_ms(), 1_000);
    // TTL 120 s from t = 1 000 ms
    assert_eq!(e.expires_ms(), 121_000);
}

#[test]
fn address_record_before_srv_still_attaches() {
    let bytes = MsgBuilder::response()
        .answer("host-a.local", TYPE_AAAA, true, 120, &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        .answer("Cam._http._tcp.local", TYPE_SRV, true, 120, &srv_rdata(0, 0, 80, "host-a.local"))
        .build();
    let mut inv: Inventory<2> = Inventory::new();
    observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    let e = inv.get_dotted(b"Cam._http._tcp.local").unwrap();
    assert_eq!(e.addresses().len(), 1);
    assert!(matches!(e.addresses()[0], HostAddress::V6(_)));
}

#[test]
fn expiry_uses_caller_time() {
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &MdnsPolicy::new());
    assert_eq!(inv.expire(119_999), 0);
    assert_eq!(inv.len(), 1);
    assert_eq!(inv.expire(120_000), 1);
    assert!(inv.is_empty());
}

#[test]
fn goodbye_without_grace_removes_immediately() {
    let policy = MdnsPolicy::new().with_goodbye_grace_ms(0);
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &policy);
    let bye = MsgBuilder::response()
        .answer("_ipp._tcp.local", TYPE_PTR, false, 0, &ptr_rdata("Printer._ipp._tcp.local"))
        .build();
    observe(&mut inv, &bye, 5_000, &policy);
    assert!(inv.is_empty());
    assert_eq!(inv.stats().goodbyes, 1);
}

#[test]
fn goodbye_with_grace_expires_one_second_later() {
    let policy = MdnsPolicy::new();
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &policy);
    let bye = MsgBuilder::response()
        .answer("Printer._ipp._tcp.local", TYPE_SRV, true, 0, &srv_rdata(0, 0, 631, "printer-01.local"))
        .build();
    observe(&mut inv, &bye, 5_000, &policy);
    let e = inv.get_dotted(b"Printer._ipp._tcp.local").unwrap();
    assert!(e.is_goodbye());
    assert_eq!(e.expires_ms(), 6_000);
    assert_eq!(inv.expire(5_999), 0);
    assert_eq!(inv.expire(6_000), 1);
}

#[test]
fn reannouncement_cancels_goodbye() {
    let policy = MdnsPolicy::new();
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &policy);
    let bye = MsgBuilder::response()
        .answer("_ipp._tcp.local", TYPE_PTR, false, 0, &ptr_rdata("Printer._ipp._tcp.local"))
        .build();
    observe(&mut inv, &bye, 1_000, &policy);
    observe(&mut inv, &printer_announcement(120), 1_500, &policy);
    let e = inv.get_dotted(b"Printer._ipp._tcp.local").unwrap();
    assert!(!e.is_goodbye());
    assert_eq!(e.expires_ms(), 121_500);
}

#[test]
fn goodbye_for_unknown_instance_creates_nothing() {
    let mut inv: Inventory<4> = Inventory::new();
    let bye = MsgBuilder::response()
        .answer("_ipp._tcp.local", TYPE_PTR, false, 0, &ptr_rdata("Ghost._ipp._tcp.local"))
        .build();
    observe(&mut inv, &bye, 0, &MdnsPolicy::new());
    assert!(inv.is_empty());
    assert_eq!(inv.stats().goodbyes, 0);
}

#[test]
fn conflicting_srv_is_reported() {
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &MdnsPolicy::new());
    let other = MsgBuilder::response()
        .answer("Printer._ipp._tcp.local", TYPE_SRV, true, 120, &srv_rdata(0, 0, 8631, "printer-01.local"))
        .build();
    let findings = observe(&mut inv, &other, 10, &MdnsPolicy::new());
    assert_eq!(
        findings,
        vec![Finding::new(FindingKind::ConflictingSrv { cache_flush: true }, Location::Record(0))]
    );
    assert_eq!(inv.get_dotted(b"Printer._ipp._tcp.local").unwrap().port(), Some(8631));
}

#[test]
fn identical_srv_refresh_is_not_a_conflict() {
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &MdnsPolicy::new());
    let findings = observe(&mut inv, &printer_announcement(120), 60_000, &MdnsPolicy::new());
    assert!(findings.is_empty());
}

#[test]
fn srv_target_change_clears_addresses() {
    let mut inv: Inventory<4> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &MdnsPolicy::new());
    let moved = MsgBuilder::response()
        .answer("Printer._ipp._tcp.local", TYPE_SRV, true, 120, &srv_rdata(0, 0, 631, "printer-02.local"))
        .build();
    observe(&mut inv, &moved, 1, &MdnsPolicy::new());
    let e = inv.get_dotted(b"Printer._ipp._tcp.local").unwrap();
    assert!(e.addresses().is_empty());
    assert!(e.target().eq_dotted(b"printer-02.local"));
}

#[test]
fn watchlisted_txt_key_is_reported_once_case_insensitively() {
    let watch: &[&[u8]] = &[&b"model"[..], &b"serial"[..]];
    let policy = MdnsPolicy::new().with_txt_key_watchlist(watch);
    let bytes = MsgBuilder::response()
        .answer(
            "Printer._ipp._tcp.local",
            TYPE_TXT,
            true,
            120,
            &txt_rdata(&[&b"SERIAL=SYNTH-0001"[..], &b"serial=dup"[..]]),
        )
        .build();
    let mut inv: Inventory<4> = Inventory::new();
    let findings = observe(&mut inv, &bytes, 0, &policy);
    assert_eq!(
        findings,
        vec![Finding::new(FindingKind::WatchlistedTxtKey { watch_index: 1 }, Location::Record(0))]
    );
    assert_eq!(inv.get_dotted(b"Printer._ipp._tcp.local").unwrap().txt_watch_hits(), 0b10);
}

#[test]
fn malformed_txt_and_invalid_key_are_reported() {
    // String length 9 but only 3 bytes follow; first string has a control byte key.
    let rdata = [2u8, 0x01, b'x', 9, b'a', b'b', b'c'];
    let bytes = MsgBuilder::response()
        .answer("Printer._ipp._tcp.local", TYPE_TXT, true, 120, &rdata)
        .build();
    let mut inv: Inventory<4> = Inventory::new();
    let findings = observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    assert!(findings.contains(&Finding::new(FindingKind::MalformedTxt, Location::Record(0))));
    assert!(findings.contains(&Finding::new(FindingKind::InvalidTxtKey, Location::Record(0))));
}

#[test]
fn non_local_names_are_reported_when_required() {
    let bytes = MsgBuilder::response()
        .answer("printer.example.com", TYPE_A, true, 120, &[192, 0, 2, 1])
        .answer("1.2.0.192.in-addr.arpa", TYPE_PTR, true, 120, &ptr_rdata("printer.local"))
        .answer("10.1.254.169.in-addr.arpa", TYPE_PTR, true, 120, &ptr_rdata("printer.local"))
        .build();
    let mut inv: Inventory<4> = Inventory::new();
    let findings = observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    assert_eq!(
        findings,
        vec![
            Finding::new(FindingKind::NameNotLocal, Location::Record(0)),
            Finding::new(FindingKind::NameNotLocal, Location::Record(1)),
        ]
    );
    let relaxed = MdnsPolicy::new().with_require_local_names(false);
    assert!(observe(&mut inv, &bytes, 0, &relaxed).is_empty());
    // Reverse-mapping PTRs are not service PTRs.
    assert_eq!(inv.stats().ignored_records, 4);
}

#[test]
fn oversized_record_threshold_is_exclusive() {
    let policy = MdnsPolicy::new().with_max_rdata_len(4);
    let at_limit = MsgBuilder::response()
        .answer("h.local", TYPE_A, true, 120, &[192, 0, 2, 1])
        .build();
    let mut inv: Inventory<1> = Inventory::new();
    assert!(observe(&mut inv, &at_limit, 0, &policy).is_empty());
    let policy = MdnsPolicy::new().with_max_rdata_len(3);
    assert_eq!(
        observe(&mut inv, &at_limit, 0, &policy),
        vec![Finding::new(
            FindingKind::OversizedRecord { rtype: 1, rdata_len: 4 },
            Location::Record(0)
        )]
    );
}

#[test]
fn non_zero_opcode_or_rcode_ignores_message() {
    let mut inv: Inventory<4> = Inventory::new();
    let mut bytes = printer_announcement(120);
    bytes[2] = 0x84 | (1 << 3); // opcode 1 (IQUERY)
    let msg = Message::parse(&bytes).unwrap();
    let mut findings = Vec::new();
    let summary = inv.observe(&msg, 0, &MdnsPolicy::new(), |f| findings.push(f));
    assert!(summary.ignored);
    assert!(inv.is_empty());
    assert_eq!(findings, vec![Finding::new(FindingKind::NonZeroOpcode(1), Location::Message)]);

    let mut bytes = printer_announcement(120);
    bytes[3] = 0x03; // rcode 3
    let findings = observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    assert_eq!(findings, vec![Finding::new(FindingKind::NonZeroRcode(3), Location::Message)]);
    assert!(inv.is_empty());
}

#[test]
fn queries_count_unicast_bit_and_do_not_update_inventory() {
    let bytes = MsgBuilder::query()
        .question("_ipp._tcp.local", TYPE_PTR, true)
        .question("_http._tcp.local", TYPE_PTR, false)
        .answer("_ipp._tcp.local", TYPE_PTR, false, 4500, &ptr_rdata("Known._ipp._tcp.local"))
        .build();
    let msg = Message::parse(&bytes).unwrap();
    let mut inv: Inventory<4> = Inventory::new();
    let summary = inv.observe(&msg, 0, &MdnsPolicy::new(), |_| {});
    assert_eq!(summary.questions, 2);
    assert_eq!(summary.unicast_response_questions, 1);
    assert_eq!(summary.records, 1);
    assert_eq!(summary.cache_flush_records, 0);
    assert!(!summary.applied);
    assert!(inv.is_empty());
}

#[test]
fn cache_flush_statistic_counts_response_records_only() {
    // RFC 6762 §10.2: the cache-flush bit is defined only for records in
    // responses. A query whose known-answer and additional records carry the
    // top rrclass bit must not be counted.
    let query = MsgBuilder::query()
        .question("_ipp._tcp.local", TYPE_PTR, false)
        .answer("_ipp._tcp.local", TYPE_PTR, true, 4500, &ptr_rdata("Known._ipp._tcp.local"))
        .additional("printer-01.local", TYPE_A, true, 120, &[192, 0, 2, 10])
        .build();
    let msg = Message::parse(&query).unwrap();
    let mut inv: Inventory<4> = Inventory::new();
    let summary = inv.observe(&msg, 0, &MdnsPolicy::new(), |_| {});
    assert!(!summary.applied);
    assert_eq!(summary.records, 2);
    assert_eq!(summary.cache_flush_records, 0);
    assert!(inv.is_empty());

    // `printer_announcement` is a response whose SRV and TXT answers and A
    // additional record set the bit; the PTR answer does not: 3 of 4.
    let bytes = printer_announcement(120);
    let msg = Message::parse(&bytes).unwrap();
    let summary = inv.observe(&msg, 0, &MdnsPolicy::new(), |_| {});
    assert!(summary.applied);
    assert_eq!(summary.records, 4);
    assert_eq!(summary.cache_flush_records, 3);
}

#[test]
fn capacity_exhaustion_reports_inventory_full() {
    let mut inv: Inventory<2> = Inventory::new();
    let mut builder = MsgBuilder::response();
    for name in ["A._ipp._tcp.local", "B._ipp._tcp.local", "C._ipp._tcp.local"] {
        builder = builder.answer("_ipp._tcp.local", TYPE_PTR, false, 120, &ptr_rdata(name));
    }
    let findings = observe(&mut inv, &builder.build(), 0, &MdnsPolicy::new());
    assert_eq!(inv.len(), 2);
    assert_eq!(findings, vec![Finding::new(FindingKind::InventoryFull, Location::Record(2))]);
    assert_eq!(inv.stats().table_full, 1);
}

#[test]
fn full_table_reuses_expired_slots() {
    let mut inv: Inventory<1> = Inventory::new();
    observe(&mut inv, &printer_announcement(1), 0, &MdnsPolicy::new());
    let other = MsgBuilder::response()
        .answer("_http._tcp.local", TYPE_PTR, false, 120, &ptr_rdata("Web._http._tcp.local"))
        .build();
    let findings = observe(&mut inv, &other, 1_000, &MdnsPolicy::new());
    assert!(findings.is_empty());
    assert!(inv.get_dotted(b"Web._http._tcp.local").is_some());
}

#[test]
fn service_type_enumeration_is_tracked() {
    let bytes = MsgBuilder::response()
        .answer("_services._dns-sd._udp.local", TYPE_PTR, false, 4500, &ptr_rdata("_ipp._tcp.local"))
        .answer("_services._dns-sd._udp.local", TYPE_PTR, false, 4500, &ptr_rdata("_http._tcp.local"))
        .build();
    let mut inv: Inventory<1> = Inventory::new();
    observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    assert_eq!(inv.service_types().count(), 2);
    assert!(inv.is_empty(), "enumeration does not create instances");
    assert!(inv.service_types().any(|t| t.name().eq_dotted(b"_http._tcp.local")));
}

#[test]
fn subtype_ptr_derives_base_service_type() {
    let bytes = MsgBuilder::response()
        .answer("_printer._sub._http._tcp.local", TYPE_PTR, false, 120, &ptr_rdata("Web._http._tcp.local"))
        .build();
    let mut inv: Inventory<1> = Inventory::new();
    observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    let e = inv.get_dotted(b"Web._http._tcp.local").unwrap();
    assert!(e.service_type().eq_dotted(b"_http._tcp.local"));
}

#[test]
fn instance_name_over_capacity_is_reported_not_stored() {
    // 1+63 + 1+63 + 1+4 ("_ipp") + 1+4 ("_tcp") + 1+5 ("local") = 144 > INSTANCE_NAME_CAP (128)
    let long = format!("{}.{}._ipp._tcp.local", "a".repeat(63), "b".repeat(63));
    let bytes = MsgBuilder::response()
        .answer("_ipp._tcp.local", TYPE_PTR, false, 120, &ptr_rdata(&long))
        .build();
    let mut inv: Inventory<1> = Inventory::new();
    let findings = observe(&mut inv, &bytes, 0, &MdnsPolicy::new());
    assert_eq!(findings, vec![Finding::new(FindingKind::NameExceedsCapacity, Location::Record(0))]);
    assert!(inv.is_empty());
}

#[test]
fn address_goodbye_removes_only_that_address() {
    let mut inv: Inventory<1> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &MdnsPolicy::new());
    let bye = MsgBuilder::response()
        .answer("printer-01.local", TYPE_A, true, 0, &[192, 0, 2, 10])
        .build();
    observe(&mut inv, &bye, 1, &MdnsPolicy::new());
    let e = inv.get_dotted(b"Printer._ipp._tcp.local").unwrap();
    assert!(e.addresses().is_empty());
    assert_eq!(e.port(), Some(631));
}

#[test]
fn debug_output_is_redacted() {
    let mut inv: Inventory<1> = Inventory::new();
    observe(&mut inv, &printer_announcement(120), 0, &MdnsPolicy::new());
    let e = inv.iter().next().unwrap();
    let s = format!("{e:?} {inv:?}");
    assert!(!s.contains("Printer"));
    assert!(!s.contains("printer-01"));
    assert!(!s.contains("192"));
    // Display is the explicit opt-in to see the name.
    assert_eq!(format!("{}", e.instance_name()), "Printer._ipp._tcp.local");
}
