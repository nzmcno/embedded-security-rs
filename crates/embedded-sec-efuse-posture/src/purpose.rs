//! Key purpose values (`KEY_PURPOSE_n`).

use core::fmt;

/// Purpose programmed into `KEY_PURPOSE_n` for key block `BLOCK_KEYn`.
///
/// Values 0..=11 follow ESP-IDF v6.1.1 `esp_efuse_purpose_t`
/// (`components/efuse/esp32s3/include/esp_efuse_chip.h`) and ESP32-S3 TRM
/// v1.8 Table 5.3-2. Values 12..=15 are not assigned on ESP32-S3 and decode
/// to [`KeyPurpose::Unknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyPurpose {
    /// 0: user purposes (software-only use); also the value of an unused block.
    User,
    /// 1: reserved.
    Reserved,
    /// 2: `XTS_AES_256_KEY_1` (flash/PSRAM encryption, first half of a 512-bit key).
    XtsAes256Key1,
    /// 3: `XTS_AES_256_KEY_2` (flash/PSRAM encryption, second half of a 512-bit key).
    XtsAes256Key2,
    /// 4: `XTS_AES_128_KEY` (flash/PSRAM encryption, 256-bit key).
    XtsAes128Key,
    /// 5: HMAC downstream mode (all downstream uses).
    HmacDownAll,
    /// 6: JTAG soft re-enable key (HMAC downstream mode).
    HmacDownJtag,
    /// 7: Digital Signature peripheral key (HMAC downstream mode).
    HmacDownDigitalSignature,
    /// 8: HMAC upstream mode.
    HmacUp,
    /// 9: `SECURE_BOOT_DIGEST0` (Secure Boot v2 public key digest, slot 0).
    SecureBootDigest0,
    /// 10: `SECURE_BOOT_DIGEST1` (slot 1).
    SecureBootDigest1,
    /// 11: `SECURE_BOOT_DIGEST2` (slot 2).
    SecureBootDigest2,
    /// Any other value (12..=15 from a 4-bit field).
    Unknown(u8),
}

impl KeyPurpose {
    /// Decodes a raw purpose value. Total: unassigned values map to `Unknown`.
    #[must_use]
    pub const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::User,
            1 => Self::Reserved,
            2 => Self::XtsAes256Key1,
            3 => Self::XtsAes256Key2,
            4 => Self::XtsAes128Key,
            5 => Self::HmacDownAll,
            6 => Self::HmacDownJtag,
            7 => Self::HmacDownDigitalSignature,
            8 => Self::HmacUp,
            9 => Self::SecureBootDigest0,
            10 => Self::SecureBootDigest1,
            11 => Self::SecureBootDigest2,
            other => Self::Unknown(other),
        }
    }

    /// The raw value (inverse of [`KeyPurpose::from_raw`] for decoded values).
    #[must_use]
    pub const fn raw(self) -> u8 {
        match self {
            Self::User => 0,
            Self::Reserved => 1,
            Self::XtsAes256Key1 => 2,
            Self::XtsAes256Key2 => 3,
            Self::XtsAes128Key => 4,
            Self::HmacDownAll => 5,
            Self::HmacDownJtag => 6,
            Self::HmacDownDigitalSignature => 7,
            Self::HmacUp => 8,
            Self::SecureBootDigest0 => 9,
            Self::SecureBootDigest1 => 10,
            Self::SecureBootDigest2 => 11,
            Self::Unknown(raw) => raw,
        }
    }

    /// ESP-IDF style name, e.g. `"XTS_AES_128_KEY"`; `"UNKNOWN"` for unassigned values.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::User => "USER",
            Self::Reserved => "RESERVED",
            Self::XtsAes256Key1 => "XTS_AES_256_KEY_1",
            Self::XtsAes256Key2 => "XTS_AES_256_KEY_2",
            Self::XtsAes128Key => "XTS_AES_128_KEY",
            Self::HmacDownAll => "HMAC_DOWN_ALL",
            Self::HmacDownJtag => "HMAC_DOWN_JTAG",
            Self::HmacDownDigitalSignature => "HMAC_DOWN_DIGITAL_SIGNATURE",
            Self::HmacUp => "HMAC_UP",
            Self::SecureBootDigest0 => "SECURE_BOOT_DIGEST0",
            Self::SecureBootDigest1 => "SECURE_BOOT_DIGEST1",
            Self::SecureBootDigest2 => "SECURE_BOOT_DIGEST2",
            Self::Unknown(_) => "UNKNOWN",
        }
    }

    /// Flash/PSRAM encryption key (`XTS_AES_*`).
    #[must_use]
    pub const fn is_xts_aes(self) -> bool {
        matches!(
            self,
            Self::XtsAes256Key1 | Self::XtsAes256Key2 | Self::XtsAes128Key
        )
    }

    /// HMAC key (upstream or any downstream use).
    #[must_use]
    pub const fn is_hmac(self) -> bool {
        matches!(
            self,
            Self::HmacDownAll | Self::HmacDownJtag | Self::HmacDownDigitalSignature | Self::HmacUp
        )
    }

    /// Secret key material that ESP-IDF `esp_efuse_write_key` read-protects
    /// (XTS-AES and HMAC purposes).
    #[must_use]
    pub const fn is_secret(self) -> bool {
        self.is_xts_aes() || self.is_hmac()
    }

    /// Secure Boot v2 digest slot (0..=2) for `SECURE_BOOT_DIGESTs` purposes.
    #[must_use]
    pub const fn secure_boot_digest_slot(self) -> Option<u8> {
        match self {
            Self::SecureBootDigest0 => Some(0),
            Self::SecureBootDigest1 => Some(1),
            Self::SecureBootDigest2 => Some(2),
            _ => None,
        }
    }

    /// `RESERVED` or an unassigned value: nothing on ESP32-S3 should use it.
    #[must_use]
    pub const fn is_unrecognized(self) -> bool {
        matches!(self, Self::Reserved | Self::Unknown(_))
    }
}

impl fmt::Display for KeyPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(raw) => write!(f, "UNKNOWN({raw})"),
            other => f.write_str(other.name()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::KeyPurpose;
    use std::string::ToString;

    #[test]
    fn all_four_bit_values_round_trip() {
        for raw in 0..=15u8 {
            let p = KeyPurpose::from_raw(raw);
            assert_eq!(p.raw(), raw);
            assert_eq!(matches!(p, KeyPurpose::Unknown(_)), raw >= 12, "{raw}");
        }
        for raw in 12..=255u8 {
            assert_eq!(KeyPurpose::from_raw(raw), KeyPurpose::Unknown(raw));
        }
    }

    #[test]
    fn known_values_match_esp_idf_enum() {
        assert_eq!(KeyPurpose::from_raw(0), KeyPurpose::User);
        assert_eq!(KeyPurpose::from_raw(1), KeyPurpose::Reserved);
        assert_eq!(KeyPurpose::from_raw(2), KeyPurpose::XtsAes256Key1);
        assert_eq!(KeyPurpose::from_raw(3), KeyPurpose::XtsAes256Key2);
        assert_eq!(KeyPurpose::from_raw(4), KeyPurpose::XtsAes128Key);
        assert_eq!(KeyPurpose::from_raw(5), KeyPurpose::HmacDownAll);
        assert_eq!(KeyPurpose::from_raw(6), KeyPurpose::HmacDownJtag);
        assert_eq!(KeyPurpose::from_raw(7), KeyPurpose::HmacDownDigitalSignature);
        assert_eq!(KeyPurpose::from_raw(8), KeyPurpose::HmacUp);
        assert_eq!(KeyPurpose::from_raw(9), KeyPurpose::SecureBootDigest0);
        assert_eq!(KeyPurpose::from_raw(10), KeyPurpose::SecureBootDigest1);
        assert_eq!(KeyPurpose::from_raw(11), KeyPurpose::SecureBootDigest2);
    }

    #[test]
    fn classification() {
        for raw in 0..=15u8 {
            let p = KeyPurpose::from_raw(raw);
            assert_eq!(p.is_xts_aes(), (2..=4).contains(&raw), "{raw}");
            assert_eq!(p.is_hmac(), (5..=8).contains(&raw), "{raw}");
            assert_eq!(p.is_secret(), (2..=8).contains(&raw), "{raw}");
            assert_eq!(
                p.secure_boot_digest_slot(),
                if (9..=11).contains(&raw) { Some(raw - 9) } else { None },
                "{raw}"
            );
            assert_eq!(p.is_unrecognized(), raw == 1 || raw >= 12, "{raw}");
        }
    }

    #[test]
    fn display() {
        assert_eq!(KeyPurpose::XtsAes128Key.to_string(), "XTS_AES_128_KEY");
        assert_eq!(KeyPurpose::Unknown(13).to_string(), "UNKNOWN(13)");
        assert_eq!(KeyPurpose::SecureBootDigest2.to_string(), "SECURE_BOOT_DIGEST2");
    }
}
