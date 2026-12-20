//! Posture check for a supplied `nvs_keys` partition (flash-encryption-based NVS
//! encryption scheme).
//!
//! Layout (ESP-IDF "NVS Encryption" guide; `nvs_flash_read_security_cfg` in
//! `nvs_api.cpp`): XTS encryption key (32 bytes), XTS tweak key (32 bytes), CRC32 (u32
//! LE) = `esp_rom_crc32_le(0xFFFFFFFF, keys, 64)`. All 68 bytes `0xFF` = uninitialized.
//! On a device the partition is flash-encrypted, so a raw dump should not verify.
//!
//! The key bytes are read only to compute the CRC; they are never copied into a
//! returned value or printed.

use crate::crc::nvs_crc32;
use crate::error::Error;
use crate::finding::Finding;

/// Bytes examined: two 32-byte keys and a CRC32.
pub const KEY_PARTITION_LEN: usize = 68;

/// Classification of a supplied `nvs_keys` partition dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyPartitionState {
    /// All 68 bytes are `0xFF`: no keys generated yet.
    Uninitialized,
    /// The CRC over the two keys verifies: key material is readable in plaintext in this
    /// dump (the partition is not protected by flash encryption).
    PlaintextKeys,
    /// Neither erased nor CRC-valid: consistent with a flash-encrypted key partition (or
    /// corruption, or not an `nvs_keys` partition).
    Unrecognized,
}

impl KeyPartitionState {
    /// Finding to report, if any.
    #[must_use]
    pub const fn finding(self) -> Option<Finding> {
        match self {
            Self::PlaintextKeys => Some(Finding::KeyPartitionPlaintext),
            Self::Uninitialized | Self::Unrecognized => None,
        }
    }
}

/// Classifies the first 68 bytes of a supplied `nvs_keys` partition.
///
/// # Errors
///
/// [`Error::Truncated`] when fewer than 68 bytes are supplied.
pub fn assess_key_partition(bytes: &[u8]) -> Result<KeyPartitionState, Error> {
    let truncated = Error::Truncated {
        needed: KEY_PARTITION_LEN,
        available: bytes.len(),
    };
    let head = bytes.get(..KEY_PARTITION_LEN).ok_or(truncated)?;
    if head.iter().all(|&b| b == 0xFF) {
        return Ok(KeyPartitionState::Uninitialized);
    }
    let (keys, crc) = head.split_at_checked(64).ok_or(truncated)?;
    let stored: [u8; 4] = crc.try_into().map_err(|_| truncated)?;
    if nvs_crc32(keys) == u32::from_le_bytes(stored) {
        Ok(KeyPartitionState::PlaintextKeys)
    } else {
        Ok(KeyPartitionState::Unrecognized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn synthetic_keys() -> Vec<u8> {
        // Obviously synthetic key bytes; the CRC is computed with the crate's function.
        let mut v = std::vec![0x11u8; 32];
        v.extend_from_slice(&[0x22u8; 32]);
        let crc = nvs_crc32(&v);
        v.extend_from_slice(&crc.to_le_bytes());
        v
    }

    #[test]
    fn classifies() {
        assert_eq!(
            assess_key_partition(&[0xFF; 4096]),
            Ok(KeyPartitionState::Uninitialized)
        );
        let good = synthetic_keys();
        assert_eq!(assess_key_partition(&good), Ok(KeyPartitionState::PlaintextKeys));
        let mut bad = good.clone();
        bad[0] ^= 1;
        assert_eq!(assess_key_partition(&bad), Ok(KeyPartitionState::Unrecognized));
        assert_eq!(
            KeyPartitionState::PlaintextKeys.finding(),
            Some(Finding::KeyPartitionPlaintext)
        );
        assert_eq!(KeyPartitionState::Unrecognized.finding(), None);
    }

    #[test]
    fn truncation() {
        for len in 0..KEY_PARTITION_LEN {
            assert_eq!(
                assess_key_partition(&std::vec![0xFF; len]),
                Err(Error::Truncated { needed: 68, available: len })
            );
        }
    }

    #[test]
    fn debug_does_not_carry_key_bytes() {
        let state = assess_key_partition(&synthetic_keys()).unwrap();
        let s = std::format!("{state:?}");
        assert_eq!(s, "PlaintextKeys");
    }
}
