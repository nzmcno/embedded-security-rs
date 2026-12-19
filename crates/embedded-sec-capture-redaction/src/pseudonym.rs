//! Keyed pseudonyms (feature `pseudonymize`).
//!
//! A pseudonym is the leading bytes of HMAC-SHA256(key, domain || address)
//! (RFC 2104, FIPS 180-4), computed with the RustCrypto `hmac` and `sha2`
//! crates; nothing cryptographic is implemented here. A domain tag separates
//! MAC, IPv4 and IPv6 inputs.

/// Domain tag for MAC addresses.
pub(crate) const MAC_DOMAIN: &[u8] = b"embedded-sec-capture-redaction/v1/mac";
/// Domain tag for IPv4 addresses.
pub(crate) const IPV4_DOMAIN: &[u8] = b"embedded-sec-capture-redaction/v1/ipv4";
/// Domain tag for IPv6 addresses.
pub(crate) const IPV6_DOMAIN: &[u8] = b"embedded-sec-capture-redaction/v1/ipv6";

#[cfg(feature = "pseudonymize")]
mod imp {
    use core::fmt;

    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    use zeroize::Zeroize;

    /// Length of a [`PseudonymKey`] in bytes.
    pub const KEY_LEN: usize = 32;

    /// Secret key for keyed pseudonymisation.
    ///
    /// - Generate it from a cryptographically secure source outside this crate
    ///   and keep it secret: anyone holding it can map candidate addresses to
    ///   pseudonyms (the MAC and IPv4 spaces are small enough to enumerate).
    /// - Use one key per dataset whose records must stay linkable; rotate it
    ///   to break linkability between datasets.
    /// - The key bytes are zeroed on drop (`zeroize`). Copies made by the
    ///   caller (e.g. the array passed to [`PseudonymKey::new`]) and the HMAC
    ///   state inside a redaction call are not.
    /// - `Debug` never prints the key.
    pub struct PseudonymKey {
        bytes: [u8; KEY_LEN],
    }

    impl PseudonymKey {
        /// Wraps 32 secret bytes.
        #[must_use]
        pub fn new(bytes: [u8; KEY_LEN]) -> Self {
            Self { bytes }
        }

        /// Copies a key from a slice; `None` unless it is exactly 32 bytes.
        #[must_use]
        pub fn from_slice(bytes: &[u8]) -> Option<Self> {
            let arr: [u8; KEY_LEN] = bytes.try_into().ok()?;
            Some(Self { bytes: arr })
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

    /// Fills `out` (at most 32 bytes) with HMAC-SHA256(key, domain || input).
    /// Returns `false` (leaving `out` untouched) if that is not possible.
    pub(crate) fn fill(key: &PseudonymKey, domain: &[u8], input: &[u8], out: &mut [u8]) -> bool {
        // HMAC accepts keys of any length, so this does not fail in practice.
        let Ok(mut mac) = <Hmac<Sha256> as Mac>::new_from_slice(&key.bytes) else {
            return false;
        };
        mac.update(domain);
        mac.update(input);
        let digest = mac.finalize().into_bytes();
        let Some(src) = digest.get(..out.len()) else {
            return false;
        };
        out.copy_from_slice(src);
        true
    }
}

#[cfg(not(feature = "pseudonymize"))]
mod imp {
    /// Uninhabited stand-in: without the feature no key can exist.
    pub(crate) enum PseudonymKey {}

    pub(crate) fn fill(_key: &PseudonymKey, _domain: &[u8], _input: &[u8], _out: &mut [u8]) -> bool {
        false
    }
}

#[cfg(not(feature = "pseudonymize"))]
pub(crate) use imp::PseudonymKey;
#[cfg(feature = "pseudonymize")]
pub use imp::{PseudonymKey, KEY_LEN};

/// Fills `out` with a keyed pseudonym of `input`; `false` without a key.
pub(crate) fn keyed_fill(
    key: Option<&PseudonymKey>,
    domain: &[u8],
    input: &[u8],
    out: &mut [u8],
) -> bool {
    match key {
        Some(k) => imp::fill(k, domain, input, out),
        None => false,
    }
}

#[cfg(all(test, feature = "pseudonymize"))]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_key_dependent() {
        let k1 = PseudonymKey::new([1u8; 32]);
        let k2 = PseudonymKey::new([2u8; 32]);
        let input = [0x02, 0, 0, 0, 0, 1];
        let (mut a, mut b, mut c) = ([0u8; 6], [0u8; 6], [0u8; 6]);
        assert!(keyed_fill(Some(&k1), MAC_DOMAIN, &input, &mut a));
        assert!(keyed_fill(Some(&k1), MAC_DOMAIN, &input, &mut b));
        assert!(keyed_fill(Some(&k2), MAC_DOMAIN, &input, &mut c));
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn domain_separation() {
        let k = PseudonymKey::new([7u8; 32]);
        let input = [192, 0, 2, 1];
        let (mut a, mut b) = ([0u8; 4], [0u8; 4]);
        keyed_fill(Some(&k), IPV4_DOMAIN, &input, &mut a);
        keyed_fill(Some(&k), MAC_DOMAIN, &input, &mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn output_longer_than_digest_rejected() {
        let k = PseudonymKey::new([0u8; 32]);
        let mut out = [0xAAu8; 33];
        assert!(!keyed_fill(Some(&k), MAC_DOMAIN, &[], &mut out));
        assert_eq!(out, [0xAAu8; 33]);
    }

    #[test]
    fn key_from_slice_length() {
        assert!(PseudonymKey::from_slice(&[0u8; 31]).is_none());
        assert!(PseudonymKey::from_slice(&[0u8; 32]).is_some());
        assert!(PseudonymKey::from_slice(&[0u8; 33]).is_none());
    }

    #[test]
    fn debug_redacts_key() {
        let k = PseudonymKey::new([0x41u8; 32]);
        let text = std::format!("{k:?}");
        assert_eq!(text, "PseudonymKey([REDACTED])");
    }

    #[test]
    fn no_key_means_no_pseudonym() {
        let mut out = [0u8; 4];
        assert!(!keyed_fill(None, IPV4_DOMAIN, &[1, 2, 3, 4], &mut out));
    }
}
