//! Property tests: decoding is total and never panics.

use embedded_sec_efuse_posture::{
    assess, decode, decode_le_bytes, Block0, Chip, Error, FindingCode, FlashEncryption,
    JtagState, Severity, Subject, BLOCK0_BYTES, KEY_BLOCKS, MAX_FINDINGS,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn any_words_decode_and_render(words in any::<[u32; 6]>()) {
        let block = Block0::from_words(words);
        let posture = decode(Chip::Esp32S3, &block).expect("total for ESP32-S3");
        let findings = assess(&posture);
        // 11 device-level + 3 digest-slot + 19 key-block findings at most.
        prop_assert!(findings.len() <= 33);
        prop_assert!(findings.len() <= MAX_FINDINGS);
        prop_assert_eq!(findings.dropped(), 0);
        prop_assert_eq!(posture.findings(), findings);
        prop_assert_eq!(posture.keys().len(), KEY_BLOCKS);

        // Rendering never panics and always contains the findings header.
        let text = posture.report().to_string();
        let header = format!("findings: {}", findings.len());
        prop_assert!(text.contains(&header));
        for finding in &findings {
            let line = finding.to_string();
            prop_assert!(line.contains(finding.code().code()));
            match finding.subject() {
                Subject::KeyBlock(n) => {
                    prop_assert!(usize::from(n) < KEY_BLOCKS);
                }
                Subject::DigestSlot(s) => {
                    prop_assert!(s < 3);
                }
                Subject::Device => {}
                _ => {}
            }
        }
    }

    #[test]
    fn derived_states_are_consistent(words in any::<[u32; 6]>()) {
        let p = decode(Chip::Esp32S3, &Block0::from_words(words)).unwrap();
        let f = p.findings();
        // EFP-001 / EFP-002 mirror the flash encryption state exactly.
        let fe = p.flash_encryption();
        prop_assert_eq!(f.contains(FindingCode::FlashEncryptionDisabled), fe == FlashEncryption::Disabled);
        prop_assert_eq!(f.contains(FindingCode::FlashEncryptionDevelopmentMode), fe == FlashEncryption::Development);
        prop_assert_eq!(f.contains(FindingCode::SecureBootDisabled), !p.secure_boot_enabled());
        prop_assert_eq!(f.contains(FindingCode::PadJtagEnabled), p.pad_jtag() == JtagState::Enabled);
        prop_assert_eq!(f.contains(FindingCode::UsbJtagEnabled), p.usb_jtag() == JtagState::Enabled);
        prop_assert!(p.active_digest_count() <= 3);
        prop_assert!(p.soft_dis_jtag_bits() <= 3);
        prop_assert!(p.secure_version() <= 16);
        if f.contains(FindingCode::SecretKeyNotReadProtected) {
            prop_assert_eq!(f.max_severity(), Some(Severity::Critical));
        }
        // Emission order: digest-slot findings never follow key-block findings.
        let mut seen_key = false;
        for finding in &f {
            match finding.subject() {
                Subject::KeyBlock(_) => seen_key = true,
                Subject::DigestSlot(_) => {
                    prop_assert!(!seen_key);
                }
                _ => {}
            }
        }
    }

    #[test]
    fn bytes_round_trip(words in any::<[u32; 6]>()) {
        let block = Block0::from_words(words);
        let bytes = block.to_le_bytes();
        prop_assert_eq!(Block0::from_le_bytes(&bytes), Ok(block));
        let a = decode_le_bytes(Chip::Esp32S3, &bytes).unwrap();
        let b = decode(Chip::Esp32S3, &block).unwrap();
        prop_assert_eq!(a, b);
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        match decode_le_bytes(Chip::Esp32S3, &bytes) {
            Ok(p) => {
                prop_assert_eq!(bytes.len(), BLOCK0_BYTES);
                let _ = p.report().to_string();
            }
            Err(e) => {
                prop_assert_ne!(bytes.len(), BLOCK0_BYTES);
                prop_assert_eq!(e, Error::InvalidLength { expected: BLOCK0_BYTES, actual: bytes.len() });
            }
        }
    }

    #[test]
    fn with_field_only_touches_its_field(words in any::<[u32; 6]>(), value in any::<u32>()) {
        use embedded_sec_efuse_posture::ESP32S3_BLOCK0_FIELDS;
        let base = Block0::from_words(words);
        for def in ESP32S3_BLOCK0_FIELDS {
            let changed = base.with_field(def.field, value);
            let mask = if def.width >= 32 { u32::MAX } else { (1u32 << def.width) - 1 };
            prop_assert_eq!(changed.get(def.field), value & mask);
            for other in ESP32S3_BLOCK0_FIELDS {
                if other.field != def.field {
                    prop_assert_eq!(changed.get(other.field), base.get(other.field));
                }
            }
        }
    }
}
