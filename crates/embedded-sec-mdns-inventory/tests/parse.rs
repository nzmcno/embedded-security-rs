//! Integration tests for the message reader via the public API.

mod common;

use common::*;
use embedded_sec_mdns_inventory::{
    Error, Inventory, MdnsPolicy, Message, RData, RecordType, Section, TxtValue,
};
use proptest::prelude::*;

#[test]
fn sections_and_bits_are_reported() {
    let bytes = MsgBuilder::response()
        .answer("Printer._ipp._tcp.local", TYPE_SRV, true, 120, &srv_rdata(1, 2, 631, "printer-01.local"))
        .additional("printer-01.local", TYPE_A, false, 120, &[192, 0, 2, 10])
        .build();
    let msg = Message::parse(&bytes).unwrap();
    let recs: Vec<_> = msg.records().collect();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].section, Section::Answer);
    assert_eq!(recs[1].section, Section::Additional);
    assert_eq!(recs[1].index, 1);
    assert!(recs[0].cache_flush);
    assert_eq!(recs[0].class, 1, "cache-flush bit is removed from the class");
    assert!(!recs[1].cache_flush);
    match recs[0].data {
        RData::Srv(s) => {
            assert_eq!((s.priority, s.weight, s.port), (1, 2, 631));
            assert!(s.target.eq_dotted(b"printer-01.local"));
        }
        other => panic!("expected SRV, got {other:?}"),
    }
    assert!(matches!(recs[1].data, RData::A([192, 0, 2, 10])));
}

#[test]
fn txt_record_is_exposed() {
    let bytes = MsgBuilder::response()
        .answer(
            "Printer._ipp._tcp.local",
            TYPE_TXT,
            true,
            120,
            &txt_rdata(&[&b"rp=ipp/print"[..], &b"duplex"[..]]),
        )
        .build();
    let msg = Message::parse(&bytes).unwrap();
    let rec = msg.records().next().unwrap();
    let RData::Txt(txt) = rec.data else {
        panic!("expected TXT");
    };
    assert_eq!(txt.get(b"RP"), Some(TxtValue::Bytes(b"ipp/print")));
    assert_eq!(txt.get(b"duplex"), Some(TxtValue::Boolean));
}

#[test]
fn unknown_type_is_kept_raw() {
    let bytes = MsgBuilder::response()
        .answer("h.local", 99, false, 120, &[1, 2, 3])
        .build();
    let msg = Message::parse(&bytes).unwrap();
    let rec = msg.records().next().unwrap();
    assert_eq!(rec.rtype, RecordType::Other(99));
    assert!(matches!(rec.data, RData::Other(&[1, 2, 3])));
}

#[test]
fn bad_fixed_rdata_lengths_are_errors() {
    let a3 = MsgBuilder::response().answer("h.local", TYPE_A, true, 120, &[192, 0, 2]).build();
    assert_eq!(Message::parse(&a3).unwrap_err(), Error::BadRdataLength { rtype: 1, len: 3 });
    let aaaa4 = MsgBuilder::response().answer("h.local", TYPE_AAAA, true, 120, &[0; 4]).build();
    assert_eq!(Message::parse(&aaaa4).unwrap_err(), Error::BadRdataLength { rtype: 28, len: 4 });
    let srv6 = MsgBuilder::response().answer("x._a._tcp.local", TYPE_SRV, true, 120, &[0; 6]).build();
    assert_eq!(Message::parse(&srv6).unwrap_err(), Error::BadRdataLength { rtype: 33, len: 6 });
}

#[test]
fn trailing_bytes_are_tolerated_and_counted() {
    let mut bytes = printer_announcement(120);
    bytes.extend_from_slice(&[0xAA, 0xBB]);
    let msg = Message::parse(&bytes).unwrap();
    assert_eq!(msg.trailing_len(), 2);
}

#[test]
fn compression_loop_in_record_is_rejected() {
    // Header: response, AN=1. Owner name at offset 12 is a pointer to 12.
    let bytes: &[u8] = &[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, // header
        0xC0, 0x0C, // owner: pointer to itself (offset 12)
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 0x04, 192, 0, 2, 1,
    ];
    assert_eq!(Message::parse(bytes).unwrap_err(), Error::ForwardPointer);
}

#[test]
fn oversized_message_is_reported() {
    // One TXT record with many 255-octet strings so the message exceeds 9000 octets.
    let chunk = [b'k'; 255];
    let strings: Vec<&[u8]> = (0..36).map(|_| &chunk[..]).collect();
    let rdata = txt_rdata(&strings); // 36 * 256 = 9216 octets
    let bytes = MsgBuilder::response()
        .answer("Big._ipp._tcp.local", TYPE_TXT, true, 120, &rdata)
        .build();
    assert!(bytes.len() > 9000);
    let msg = Message::parse(&bytes).unwrap();
    let mut inv: Inventory<1> = Inventory::new();
    let mut kinds = Vec::new();
    inv.observe(&msg, 0, &MdnsPolicy::new(), |f| kinds.push(f.kind));
    assert!(kinds.contains(&embedded_sec_mdns_inventory::FindingKind::OversizedMessage));
    assert!(kinds.contains(&embedded_sec_mdns_inventory::FindingKind::OversizedRecord {
        rtype: 16,
        rdata_len: 9216
    }));
}

proptest! {
    #[test]
    fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        if let Ok(msg) = Message::parse(&bytes) {
            // Iterators must agree with the header counts after validation.
            let h = msg.header();
            prop_assert_eq!(msg.questions().count(), usize::from(h.qdcount));
            let total = usize::from(h.ancount) + usize::from(h.nscount) + usize::from(h.arcount);
            prop_assert_eq!(msg.records().count(), total);
            let mut inv: Inventory<4> = Inventory::new();
            inv.observe(&msg, 0, &MdnsPolicy::new(), |_| {});
            prop_assert!(inv.len() <= 4);
        }
    }

    #[test]
    fn mutated_announcement_never_panics(
        pos in 0usize..200,
        val in any::<u8>(),
        now in any::<u64>(),
    ) {
        let mut bytes = printer_announcement(120);
        if let Some(b) = bytes.get_mut(pos) {
            *b = val;
        }
        if let Ok(msg) = Message::parse(&bytes) {
            let mut inv: Inventory<2> = Inventory::new();
            inv.observe(&msg, now, &MdnsPolicy::new(), |_| {});
            inv.expire(now);
        }
    }
}
