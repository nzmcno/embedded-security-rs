//! Integration tests over the public API with synthetic fixtures.

mod common;

use embedded_sec_secure_boot_block::{
    crc32_iso_hdlc, Error, SignatureBlock, SignatureSector, Slot, BLOCK_LEN, SIGNATURE_AREA_LEN,
};

#[test]
fn crc_known_answer() {
    // CRC RevEng catalogue, CRC-32/ISO-HDLC check value.
    assert_eq!(crc32_iso_hdlc(b"123456789"), 0xCBF4_3926);
}

#[test]
fn image_with_signature_sector_appended() {
    // Synthetic "image": 64 KiB of application bytes followed by the sector,
    // as produced after secure padding to the MMU page boundary.
    let mut image = vec![0xA5u8; 65_536];
    image.extend_from_slice(&common::sector([Some(common::block(0x10)), None, None]));
    let sector = SignatureSector::parse(&image[65_536..]).unwrap();
    let slots = sector.slots();
    let Slot::Valid(b) = slots[0] else {
        panic!("slot 0 must be valid: {:?}", slots[0]);
    };
    assert_eq!(b.image_digest(), &[0x10; 32]);
    assert_eq!(b.rsa_exponent(), 65_537);
    assert_eq!(b.rsa_m_prime(), 7);
    assert_eq!(slots[1], Slot::Erased);
    assert_eq!(slots[2], Slot::Erased);
    assert_eq!(sector.valid_count(), 1);
}

#[test]
fn three_valid_blocks_in_order() {
    let s = common::sector([
        Some(common::block(1)),
        Some(common::block(2)),
        Some(common::block(3)),
    ]);
    let sector = SignatureSector::parse(&s).unwrap();
    let digests: Vec<u8> = sector.valid_blocks().map(|b| b.image_digest()[0]).collect();
    assert_eq!(digests, [1, 2, 3]);
}

#[test]
fn every_error_variant_reachable() {
    let good = common::block(9);
    assert_eq!(
        SignatureBlock::parse(&good[..10]),
        Err(Error::Truncated { needed: BLOCK_LEN, available: 10 })
    );
    let mut bad_magic = good;
    bad_magic[0] = 0x00;
    assert_eq!(SignatureBlock::parse(&bad_magic), Err(Error::BadMagic(0)));
    let mut ecdsa = good;
    ecdsa[1] = 0x03;
    common::seal(&mut ecdsa);
    assert_eq!(SignatureBlock::parse(&ecdsa), Err(Error::UnsupportedVersion(3)));
    let mut corrupt = good;
    corrupt[500] = corrupt[500].wrapping_add(1);
    let stored = u32::from_le_bytes([good[1196], good[1197], good[1198], good[1199]]);
    assert_eq!(
        SignatureBlock::parse(&corrupt),
        Err(Error::CrcMismatch { stored, computed: crc32_iso_hdlc(&corrupt[..1196]) })
    );
    assert_eq!(
        SignatureSector::parse(&[0u8; 100]),
        Err(Error::Truncated { needed: SIGNATURE_AREA_LEN, available: 100 })
    );
}

#[test]
fn partially_erased_slot_is_invalid_not_erased() {
    let mut slot = [0xFFu8; BLOCK_LEN];
    slot[BLOCK_LEN - 1] = 0xFE;
    let s = common::sector([Some(slot), None, None]);
    let sector = SignatureSector::parse(&s).unwrap();
    assert_eq!(sector.slot(0), Some(Slot::Invalid(Error::BadMagic(0xFF))));
}
