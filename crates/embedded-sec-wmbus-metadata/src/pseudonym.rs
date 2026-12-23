//! Keyed tokens instead of meter addresses (feature `pseudonymize`).
//!
//! A token is `HMAC-SHA256(key, label ‖ 0x00 ‖ address)`, with the label
//! `embedded-sec-wmbus-metadata/meter/v1` and the eight address bytes in the
//! order of the link layer. This is an application-level construction and not a
//! standard. HMAC and SHA-256 come from RustCrypto.
//!
//! Tokens are the same for one key, so exports that share a key can be linked.
//! A new key breaks that. There are only 10⁸ identification numbers per
//! manufacturer, version and type, so anybody with the key can try them all:
//! protect the key like any secret.

use core::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::address::MeterAddress;
use crate::Error;

type HmacSha256 = Hmac<Sha256>;

const LABEL: &[u8] = b"embedded-sec-wmbus-metadata/meter/v1";

/// Length of a key in bytes.
pub const KEY_LEN: usize = 32;

/// Length of a token in bytes.
pub const TOKEN_LEN: usize = 32;

/// Secret key for tokens. It has nothing to do with the key of a meter.
///
/// `Debug` hides it, and it is overwritten on drop. The type is neither `Clone`
/// nor `Copy`.
pub struct PseudonymKey {
    bytes: [u8; KEY_LEN],
}

impl PseudonymKey {
    /// Wraps key bytes. Take them from a cryptographic random generator; this
    /// crate makes no keys.
    #[must_use]
    pub const fn new(bytes: [u8; KEY_LEN]) -> Self {
        Self { bytes }
    }
}

impl Drop for PseudonymKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

impl fmt::Debug for PseudonymKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PseudonymKey(<redacted>)")
    }
}

/// Token for a meter. `Display` and `Debug` print it in hexadecimal.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PseudonymToken([u8; TOKEN_LEN]);

impl PseudonymToken {
    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TOKEN_LEN] {
        &self.0
    }
}

impl fmt::Display for PseudonymToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in &self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PseudonymToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PseudonymToken({self})")
    }
}

/// Makes tokens with one key.
#[derive(Debug)]
pub struct Pseudonymizer {
    key: PseudonymKey,
}

impl Pseudonymizer {
    /// Takes the key.
    #[must_use]
    pub const fn new(key: PseudonymKey) -> Self {
        Self { key }
    }

    /// Token for a meter.
    ///
    /// # Errors
    ///
    /// [`Error::KeyRejected`] if the HMAC implementation rejects the key. HMAC
    /// takes keys of any length, so this is not expected.
    pub fn meter_token(&self, meter: &MeterAddress) -> Result<PseudonymToken, Error> {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&self.key.bytes)
            .map_err(|_| Error::KeyRejected)?;
        mac.update(LABEL);
        mac.update(&[0x00]);
        mac.update(&meter.to_link_bytes());
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; TOKEN_LEN];
        for (to, from) in out.iter_mut().zip(digest.iter()) {
            *to = *from;
        }
        Ok(PseudonymToken(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{DeviceType, Manufacturer};
    use std::format;

    fn meter(identification: u32) -> MeterAddress {
        let maker = Manufacturer::from_letters(*b"AAA").unwrap();
        MeterAddress::new(maker, identification, 1, DeviceType::new(7)).unwrap()
    }

    #[test]
    fn same_meter_same_token_for_one_key_only() {
        let a = Pseudonymizer::new(PseudonymKey::new([0x11; KEY_LEN]));
        let b = Pseudonymizer::new(PseudonymKey::new([0x22; KEY_LEN]));
        assert_eq!(a.meter_token(&meter(1)), a.meter_token(&meter(1)));
        assert_ne!(a.meter_token(&meter(1)), a.meter_token(&meter(2)));
        assert_ne!(a.meter_token(&meter(1)), b.meter_token(&meter(1)));
    }

    #[test]
    fn output_forms() {
        let maker = Pseudonymizer::new(PseudonymKey::new([0xAB; KEY_LEN]));
        assert_eq!(format!("{maker:?}"), "Pseudonymizer { key: PseudonymKey(<redacted>) }");
        let token = maker.meter_token(&meter(1)).unwrap();
        assert_eq!(token.as_bytes().len(), TOKEN_LEN);
        assert_eq!(format!("{token}").len(), 64);
        assert_eq!(format!("{token:?}"), format!("PseudonymToken({token})"));
    }
}
