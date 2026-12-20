//! Rules that turn a [`Posture`] into [`Findings`].
//!
//! Each rule is documented on its [`FindingCode`] variant (condition and
//! source). Order of emission: device-level codes in code order, then digest
//! slots 0..=2, then key blocks 0..=5 (per block in code order), then
//! `EFP-021`.

use crate::finding::{Finding, FindingCode, Findings, Subject};
use crate::posture::{DownloadMode, FlashEncryption, JtagState, KeyBlock, Posture};
use crate::purpose::KeyPurpose;
use crate::table::{WrDisBit, DIGEST_SLOTS};

/// Evaluates every rule against `posture`.
///
/// Deterministic, allocation-free, bounded (6 key blocks, 3 digest slots).
#[must_use]
pub fn assess(posture: &Posture) -> Findings {
    let mut out = Findings::new();
    let device = |code| Finding::new(code, Subject::Device);

    let fe_enabled = posture.flash_encryption_enabled();
    let sb_enabled = posture.secure_boot_enabled();

    // EFP-001 / EFP-002
    match posture.flash_encryption() {
        FlashEncryption::Disabled => out.push(device(FindingCode::FlashEncryptionDisabled)),
        FlashEncryption::Development => {
            out.push(device(FindingCode::FlashEncryptionDevelopmentMode));
        }
        FlashEncryption::Release => {}
    }

    // EFP-003 / EFP-004
    if !sb_enabled {
        out.push(device(FindingCode::SecureBootDisabled));
    } else if posture.active_digest_count() == 0 {
        out.push(device(FindingCode::SecureBootNoActiveDigest));
    }

    // EFP-005 / EFP-006 / EFP-007
    let pad = posture.pad_jtag();
    let usb = posture.usb_jtag();
    if pad == JtagState::Enabled {
        out.push(device(FindingCode::PadJtagEnabled));
    }
    if usb == JtagState::Enabled {
        out.push(device(FindingCode::UsbJtagEnabled));
    }
    let relies_on_soft = pad == JtagState::SoftDisabled || usb == JtagState::SoftDisabled;
    if relies_on_soft && !posture.jtag_soft_disable_complete() {
        out.push(device(FindingCode::JtagSoftDisableIncomplete));
    }

    // EFP-008
    if posture.download_mode() == DownloadMode::Enabled {
        out.push(device(FindingCode::DownloadModeUnrestricted));
    }

    // EFP-012
    if sb_enabled && !posture.is_write_protected(WrDisBit::RdDis) {
        out.push(device(FindingCode::ReadProtectionNotWriteProtected));
    }

    // EFP-013
    if fe_enabled && !posture.is_write_protected(WrDisBit::DisableFlagsGroup) {
        out.push(device(FindingCode::DisableFlagsNotWriteProtected));
    }

    // EFP-014
    if fe_enabled && !(posture.download_icache_disabled() && posture.download_dcache_disabled()) {
        out.push(device(FindingCode::DownloadCacheNotDisabled));
    }

    // EFP-015
    if (fe_enabled || sb_enabled) && !posture.direct_boot_disabled() {
        out.push(device(FindingCode::DirectBootNotDisabled));
    }

    // EFP-019
    if xts_config_inconsistent(&posture.keys()) {
        out.push(device(FindingCode::XtsKeyConfigInconsistent));
    }

    // EFP-016 (per digest slot)
    if sb_enabled {
        for slot in 0..DIGEST_SLOTS {
            let unused = posture.digest_slot_key(slot).is_none();
            let revoked = posture.digest_slot_revoked(slot).unwrap_or(false);
            if unused && !revoked {
                out.push(Finding::new(
                    FindingCode::UnusedDigestSlotNotRevoked,
                    Subject::DigestSlot(slot),
                ));
            }
        }
    }

    // EFP-009, -010, -011, -017, -018, -020 (per key block)
    for key in posture.keys() {
        assess_key(posture, &key, &mut out);
    }

    // EFP-021
    if sb_enabled && !posture.aggressive_revoke() {
        out.push(device(FindingCode::AggressiveRevokeDisabled));
    }

    out
}

fn assess_key(posture: &Posture, key: &KeyBlock, out: &mut Findings) {
    let subject = Subject::KeyBlock(key.index());
    let purpose = key.purpose();

    if purpose.is_secret() {
        if !key.is_read_protected() {
            out.push(Finding::new(FindingCode::SecretKeyNotReadProtected, subject));
        }
        push_write_protection(key, subject, out);
        // BLOCK_KEY5 is eFuse BLOCK9.
        if purpose.is_xts_aes() && key.index() == 5 {
            out.push(Finding::new(FindingCode::XtsKeyInBlockKey5, subject));
        }
    } else if let Some(slot) = purpose.secure_boot_digest_slot() {
        // Revoked slots are skipped, as in ESP-IDF's release-mode check.
        // Only the first block carrying a slot's purpose is the one ESP-IDF uses.
        let is_slot_block = posture
            .digest_slot_key(slot)
            .is_some_and(|first| first.index() == key.index());
        if posture.digest_slot_active(slot) && is_slot_block {
            push_write_protection(key, subject, out);
            if key.is_read_protected() {
                out.push(Finding::new(
                    FindingCode::SecureBootDigestReadProtected,
                    subject,
                ));
            }
        }
    } else if purpose.is_unrecognized() {
        out.push(Finding::new(FindingCode::UnrecognizedKeyPurpose, subject));
    }
}

fn push_write_protection(key: &KeyBlock, subject: Subject, out: &mut Findings) {
    if !key.is_write_protected() {
        out.push(Finding::new(FindingCode::KeyNotWriteProtected, subject));
    }
    if !key.is_purpose_write_protected() {
        out.push(Finding::new(FindingCode::KeyPurposeNotWriteProtected, subject));
    }
}

/// `EFP-019`: exactly one half of a 512-bit key present, or a 128-bit key
/// mixed with any 256-bit half.
fn xts_config_inconsistent(keys: &[KeyBlock]) -> bool {
    let has = |p: KeyPurpose| keys.iter().any(|k| k.purpose() == p);
    let k1 = has(KeyPurpose::XtsAes256Key1);
    let k2 = has(KeyPurpose::XtsAes256Key2);
    let k128 = has(KeyPurpose::XtsAes128Key);
    (k1 != k2) || (k128 && (k1 || k2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block0::Block0;
    use crate::chip::Chip;
    use crate::finding::MAX_FINDINGS;
    use crate::posture::decode;
    use crate::table::Field;

    fn findings(b: Block0) -> Findings {
        assess(&decode(Chip::Esp32S3, &b).unwrap())
    }

    #[test]
    fn xts_consistency_rules() {
        let cases: [(&[u32], bool); 7] = [
            (&[], false),
            (&[4], false),
            (&[2, 3], false),
            (&[2], true),
            (&[3], true),
            (&[4, 2, 3], true),
            (&[4, 4], false),
        ];
        let purpose_fields = [
            Field::KeyPurpose0,
            Field::KeyPurpose1,
            Field::KeyPurpose2,
            Field::KeyPurpose3,
            Field::KeyPurpose4,
            Field::KeyPurpose5,
        ];
        for (purposes, want) in cases {
            let mut b = Block0::ZERO;
            for (field, value) in purpose_fields.iter().zip(purposes) {
                b = b.with_field(*field, *value);
            }
            let p = decode(Chip::Esp32S3, &b).unwrap();
            assert_eq!(xts_config_inconsistent(&p.keys()), want, "{purposes:?}");
        }
    }

    /// Worst case: every rule that can fire at once does (33 findings).
    #[test]
    fn worst_case_fits_capacity() {
        // FE development (cnt 0b001), SB on with no active digest, both JTAG
        // sources enabled, download enabled, no write protection,
        // KEY0..4 XTS/HMAC (unprotected), KEY5 XTS (erratum).
        let keys = Block0::ZERO
            .with_field(Field::SpiBootCryptCnt, 0b001)
            .with_field(Field::SecureBootEn, 1)
            .with_field(Field::KeyPurpose0, 4)
            .with_field(Field::KeyPurpose1, 2)
            .with_field(Field::KeyPurpose2, 5)
            .with_field(Field::KeyPurpose3, 6)
            .with_field(Field::KeyPurpose4, 8)
            .with_field(Field::KeyPurpose5, 3);
        let f = findings(keys);
        assert_eq!(f.dropped(), 0);
        assert!(f.len() <= MAX_FINDINGS);
        // Device: 002, 004, 005, 006, 008, 012, 013, 014, 015, 019, 021 = 11
        // Slots: 016 x3 = 3
        // Keys: 6 x (009, 010, 011) = 18, + 018 on KEY5 = 19
        assert_eq!(f.len(), 11 + 3 + 19);

        // Relying on an incomplete soft disable trades EFP-005/006 for EFP-007.
        let soft = keys.with_field(Field::SoftDisJtag, 0b001);
        let f = findings(soft);
        assert!(f.contains(FindingCode::JtagSoftDisableIncomplete));
        assert!(!f.contains(FindingCode::PadJtagEnabled));
        assert!(!f.contains(FindingCode::UsbJtagEnabled));
        assert_eq!(f.len(), 10 + 3 + 19);
    }
}
