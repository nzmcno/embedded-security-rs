//! Keyed pseudonymisation of BSSIDs and SSIDs (feature `pseudonymize`).
//!
//! A token is `HMAC-SHA256(key, label ‖ 0x00 ‖ data)` (HMAC per RFC 2104,
//! SHA-256 per FIPS 180-4, both provided by RustCrypto `hmac` 0.12 and
//! `sha2` 0.10):
//!
//! - BSSID: label `embedded-sec-wifi-inventory/bssid/v1`, data = 6 octets.
//! - SSID: label `embedded-sec-wifi-inventory/ssid/v1`, data = length octet
//!   followed by the SSID octets.
//!
//! The distinct labels separate the BSSID and SSID token spaces. This is an
//! application-level construction, not a standardized pseudonymisation
//! scheme. Tokens are stable for one key and therefore linkable across exports
//! that share it; rotate the key to break linkage. Anyone holding the key can
//! test guesses (the BSSID space is 2⁴⁸ and SSIDs are often guessable), so the
//! key must be protected like any secret.
//!
//! The key bytes held by [`PseudonymKey`] are zeroized on drop. The HMAC state
//! created per call inside `hmac` 0.12 is not zeroized by that crate.

use core::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::bssid::Bssid;
use crate::ssid::Ssid;
use crate::Error;

type HmacSha256 = Hmac<Sha256>;

/// Domain label for BSSID tokens.
const BSSID_LABEL: &[u8] = b"embedded-sec-wifi-inventory/bssid/v1";
/// Domain label for SSID tokens.
const SSID_LABEL: &[u8] = b"embedded-sec-wifi-inventory/ssid/v1";

/// Length of a pseudonymisation key in octets.
pub const KEY_LEN: usize = 32;

/// Length of a pseudonym token in octets (SHA-256 output).
pub const TOKEN_LEN: usize = 32;

/// A 256-bit secret key for pseudonymisation.
///
/// `Debug` never prints key material; the bytes are zeroized on drop. The type
/// is deliberately neither `Clone` nor `Copy`.
pub struct PseudonymKey {
    bytes: [u8; KEY_LEN],
}

impl PseudonymKey {
    /// Wraps caller-generated key bytes (generate them with a CSPRNG; this
    /// crate does not generate keys).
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
        f.write_str("PseudonymKey([REDACTED])")
    }
}

/// A 32-octet keyed pseudonym. `Display` and `Debug` print lower-case hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PseudonymToken([u8; TOKEN_LEN]);

impl PseudonymToken {
    /// The token octets.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; TOKEN_LEN] {
        &self.0
    }
}

impl fmt::Display for PseudonymToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for octet in &self.0 {
            write!(f, "{octet:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for PseudonymToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PseudonymToken({self})")
    }
}

/// Computes keyed pseudonyms for BSSIDs and SSIDs.
#[derive(Debug)]
pub struct Pseudonymizer {
    key: PseudonymKey,
}

impl Pseudonymizer {
    /// Takes ownership of the key.
    #[must_use]
    pub const fn new(key: PseudonymKey) -> Self {
        Self { key }
    }

    /// Pseudonym for a BSSID.
    ///
    /// # Errors
    ///
    /// [`Error::KeyRejected`] if the HMAC implementation rejects the key
    /// (HMAC accepts keys of any length, so this is not expected).
    pub fn bssid_token(&self, bssid: &Bssid) -> Result<PseudonymToken, Error> {
        self.token(BSSID_LABEL, &[], &bssid.octets())
    }

    /// Pseudonym for an SSID (length-prefixed, so `"ab"` and `"ab\0"` differ).
    ///
    /// # Errors
    ///
    /// [`Error::KeyRejected`] as for [`Pseudonymizer::bssid_token`].
    pub fn ssid_token(&self, ssid: &Ssid) -> Result<PseudonymToken, Error> {
        // SSID length is at most 32, so it always fits one octet.
        let len = u8::try_from(ssid.len()).unwrap_or(u8::MAX);
        self.token(SSID_LABEL, &[len], ssid.as_bytes())
    }

    fn token(&self, label: &[u8], prefix: &[u8], data: &[u8]) -> Result<PseudonymToken, Error> {
        let mut mac =
            <HmacSha256 as Mac>::new_from_slice(&self.key.bytes).map_err(|_| Error::KeyRejected)?;
        mac.update(label);
        mac.update(&[0x00]);
        mac.update(prefix);
        mac.update(data);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; TOKEN_LEN];
        for (dst, src) in out.iter_mut().zip(digest.iter()) {
            *dst = *src;
        }
        Ok(PseudonymToken(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    fn key(fill: u8) -> PseudonymKey {
        PseudonymKey::new([fill; KEY_LEN])
    }

    #[test]
    fn deterministic_per_key() {
        let p = Pseudonymizer::new(key(0x11));
        let b = Bssid::new([0x02, 0, 0, 0, 0, 1]);
        assert_eq!(p.bssid_token(&b), p.bssid_token(&b));
        let q = Pseudonymizer::new(key(0x11));
        assert_eq!(p.bssid_token(&b), q.bssid_token(&b));
    }

    #[test]
    fn different_keys_and_inputs_differ() {
        let p = Pseudonymizer::new(key(0x11));
        let q = Pseudonymizer::new(key(0x22));
        let b1 = Bssid::new([0x02, 0, 0, 0, 0, 1]);
        let b2 = Bssid::new([0x02, 0, 0, 0, 0, 2]);
        assert_ne!(p.bssid_token(&b1), q.bssid_token(&b1));
        assert_ne!(p.bssid_token(&b1), p.bssid_token(&b2));
    }

    #[test]
    fn bssid_and_ssid_domains_are_separated() {
        let p = Pseudonymizer::new(key(0x33));
        // Six octets that are both a BSSID and a (6-octet) SSID.
        let raw = [0x02, 0, 0, 0, 0, 1];
        let as_bssid = p.bssid_token(&Bssid::new(raw)).unwrap();
        let as_ssid = p.ssid_token(&Ssid::new(&raw).unwrap()).unwrap();
        assert_ne!(as_bssid, as_ssid);
    }

    #[test]
    fn ssid_length_prefix_distinguishes_trailing_zero() {
        let p = Pseudonymizer::new(key(0x44));
        let a = p.ssid_token(&Ssid::new(b"ab").unwrap()).unwrap();
        let b = p.ssid_token(&Ssid::new(b"ab\0").unwrap()).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn key_debug_is_redacted() {
        let k = key(0xAB);
        let s = format!("{k:?}");
        assert_eq!(s, "PseudonymKey([REDACTED])");
        assert!(!s.contains("ab"));
        let p = Pseudonymizer::new(k);
        let s = format!("{p:?}");
        assert!(s.contains("REDACTED"));
        assert!(!s.contains("171")); // 0xAB in decimal
    }

    #[test]
    fn token_display_is_64_hex_chars() {
        let p = Pseudonymizer::new(key(0x55));
        let t = p.bssid_token(&Bssid::new([0x02, 0, 0, 0, 0, 9])).unwrap();
        let s = format!("{t}");
        assert_eq!(s.len(), 64);
        assert!(s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(format!("{t:?}"), format!("PseudonymToken({s})"));
    }
}
