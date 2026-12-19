//! "Never panics" and consistency properties on arbitrary input.

mod common;

use embedded_sec_secure_boot_block::{SignatureBlock, SignatureSector, Slot, BLOCK_LEN, MAGIC};
use proptest::prelude::*;

proptest! {
    #[test]
    fn block_parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..1300)) {
        if let Ok(b) = SignatureBlock::parse(&data) {
            prop_assert_eq!(b.as_bytes()[0], MAGIC);
            prop_assert!(data.len() >= BLOCK_LEN);
        }
    }

    #[test]
    fn sector_parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4200)) {
        if let Ok(s) = SignatureSector::parse(&data) {
            let n = s.slots().iter().filter(|x| x.is_valid()).count();
            prop_assert_eq!(n, s.valid_count());
            prop_assert!(s.slot(3).is_none());
        }
    }

    #[test]
    fn single_byte_corruption_never_yields_a_different_valid_block(pos in 0usize..1196, delta in 1u8..=255) {
        let good = common::block(0x5A);
        let mut raw = good;
        raw[pos] = raw[pos].wrapping_add(delta);
        // CRC-32 detects every single-byte error, so the block is rejected.
        prop_assert!(SignatureBlock::parse(&raw).is_err());
    }

    #[test]
    fn mutated_sector_slots_are_classified(seed in any::<u8>(), pos in 0usize..3648) {
        // Bytes 1200..1216 of a block are padding outside the CRC: a flip
        // there legitimately keeps the block valid, so skip those offsets
        // in the two populated slots.
        prop_assume!(pos / BLOCK_LEN == 2 || pos % BLOCK_LEN < 1200);
        let mut s = common::sector([Some(common::block(seed)), Some(common::block(seed.wrapping_add(9))), None]);
        s[pos] ^= 0x01;
        let sector = SignatureSector::parse(&s).unwrap();
        // Exactly one slot was touched; the others keep their state.
        let touched = pos / BLOCK_LEN;
        for (i, slot) in sector.slots().iter().enumerate() {
            if i == touched {
                prop_assert!(!slot.is_valid());
            } else if i == 2 {
                prop_assert_eq!(*slot, Slot::Erased);
            } else {
                prop_assert!(slot.is_valid());
            }
        }
    }
}
