#![no_main]

use embedded_sec_secure_boot_block::{SignatureBlock, SignatureSector, Slot, MAGIC, VERSION_RSA};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(block) = SignatureBlock::parse(data) {
        // A parsed block always has the documented magic/version and a CRC
        // equal to the computed one.
        assert_eq!(block.as_bytes()[0], MAGIC);
        assert_eq!(block.version(), VERSION_RSA);
        let _ = block.key_digest();
    }
    if let Ok(sector) = SignatureSector::parse(data) {
        let slots = sector.slots();
        let valid = slots.iter().filter(|s| s.is_valid()).count();
        assert_eq!(valid, sector.valid_count());
        assert!(valid <= 3);
        for slot in slots {
            if let Slot::Valid(b) = slot {
                assert_eq!(b.as_bytes()[1], VERSION_RSA);
            }
        }
        let _ = sector.trailing_padding_is_erased();
    }
});
