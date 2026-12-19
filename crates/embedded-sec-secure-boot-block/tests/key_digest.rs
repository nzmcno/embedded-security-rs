//! Key-digest behaviour (feature `sha2`).
#![cfg(feature = "sha2")]

mod common;

use embedded_sec_secure_boot_block::{SignatureBlock, SignatureSector};

#[test]
fn key_digest_covers_key_material_only() {
    let a = common::block(0x20);
    let mut b = a;
    // Change the signature and image digest only: same key -> same digest.
    b[4] ^= 1;
    b[900] ^= 1;
    common::seal(&mut b);
    let mut c = a;
    // Change the modulus: different key digest.
    c[100] ^= 1;
    common::seal(&mut c);
    let da = SignatureBlock::parse(&a).unwrap().key_digest();
    let db = SignatureBlock::parse(&b).unwrap().key_digest();
    let dc = SignatureBlock::parse(&c).unwrap().key_digest();
    assert_eq!(da, db);
    assert_ne!(da, dc);
}

#[test]
fn find_key_digest_reports_slot_index() {
    let s = common::sector([None, Some(common::block(1)), Some(common::block(2))]);
    let sector = SignatureSector::parse(&s).unwrap();
    let wanted = SignatureBlock::parse(&common::block(2)).unwrap().key_digest();
    assert_eq!(sector.find_key_digest(&wanted), Some(2));
    assert_eq!(sector.find_key_digest(&[0u8; 32]), None);
}
