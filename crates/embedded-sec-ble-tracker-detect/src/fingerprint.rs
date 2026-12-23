//! Rotation-aware, per-session salted correlation keys.
//!
//! # Why FNV-1a (non-cryptographic) is acceptable here
//!
//! The key exists only to de-duplicate sightings of the same advertising
//! identity *within one detection session, in RAM*. It is never exported as
//! an identifier of a person, never persisted, and the salt is drawn fresh
//! per session by the caller (e.g. from the hardware RNG) and never leaves
//! the device. Under those conditions:
//!
//! - without the salt a key does not reveal the hashed input (48-bit
//!   address or a fragment of 6–32 octets for the built-in rules; caller
//!   rules may use shorter fragments, so the salt, not the input length,
//!   carries this);
//! - keys from different sessions (different salts) cannot be linked;
//! - a collision (≈ 2⁻³² per pair, same format) merges two entries: the
//!   merged entry reaches the follow rule no later than either identity
//!   alone, but both then share one re-alert hold-off.
//!
//! FNV-1a offers no resistance against an attacker who knows the salt and
//! wants to confirm a guessed input or craft collisions. That is outside this
//! threat model (the salt never leaves RAM). Do not reuse these keys for any
//! other purpose (export, cross-session linking, authentication).

use core::fmt;

use crate::TrackerCandidate;

const FNV_OFFSET_BASIS: u32 = 0x811C_9DC5;
const FNV_PRIME: u32 = 0x0100_0193;

/// FNV-1a 32-bit over `bytes`, continuing from `state`.
fn fnv1a32(mut state: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        state ^= u32::from(b);
        state = state.wrapping_mul(FNV_PRIME);
    }
    state
}

/// Caller-supplied per-session salt. Draw it from a random source at the
/// start of each session and never persist or export it.
///
/// `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionSalt([u8; 16]);

impl SessionSalt {
    /// Wraps 16 salt octets.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for SessionSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SessionSalt(<redacted>)")
    }
}

/// What a [`CorrelationKey`] was derived from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyBasis {
    /// A payload fragment documented as stable within a rotation period.
    StableFragment,
    /// The advertising address (no documented stable fragment).
    Address,
}

/// Salted 32-bit fingerprint identifying one advertising identity within a
/// session. Not reversible to the address or payload; see the module
/// documentation for the (non-cryptographic) rationale.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CorrelationKey(u32);

impl CorrelationKey {
    /// Derives the key for `candidate` seen from `address` (the 6 address
    /// octets as delivered by the controller, in any fixed byte order).
    ///
    /// If the candidate carries a documented stable fragment, the address is
    /// ignored and the key is `FNV-1a(salt ‖ 0x01 ‖ format tag ‖ fragment)`,
    /// so the identity survives a platform that re-randomises the reported
    /// address within the tracker's rotation period. Otherwise the key is
    /// `FNV-1a(salt ‖ 0x02 ‖ format tag ‖ address)`: per-address only.
    #[must_use]
    pub fn derive(salt: &SessionSalt, candidate: &TrackerCandidate<'_>, address: &[u8; 6]) -> Self {
        let tag = candidate.format().tag();
        let mut h = fnv1a32(FNV_OFFSET_BASIS, &salt.0);
        match candidate.fragment() {
            Some(frag) => {
                h = fnv1a32(h, &[0x01]);
                h = fnv1a32(h, &tag);
                h = fnv1a32(h, frag);
            }
            None => {
                h = fnv1a32(h, &[0x02]);
                h = fnv1a32(h, &tag);
                h = fnv1a32(h, address);
            }
        }
        Self(h)
    }

    /// The basis [`CorrelationKey::derive`] uses for `candidate`.
    #[must_use]
    pub const fn basis_for(candidate: &TrackerCandidate<'_>) -> KeyBasis {
        if candidate.has_stable_fragment() {
            KeyBasis::StableFragment
        } else {
            KeyBasis::Address
        }
    }

    /// Wraps a raw fingerprint (tests, caller-side keys for custom sources).
    #[must_use]
    pub const fn from_raw(value: u32) -> Self {
        Self(value)
    }

    /// The fingerprint value.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }
}

impl fmt::Debug for CorrelationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CorrelationKey({:#010x})", self.0)
    }
}

impl fmt::Display for CorrelationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08x}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify;

    #[test]
    fn fnv1a32_known_answers() {
        // FNV-1a 32 reference values (Fowler/Noll/Vo test suite).
        assert_eq!(fnv1a32(FNV_OFFSET_BASIS, b""), 0x811C_9DC5);
        // Hand derivation for "a": (0x811C9DC5 ^ 0x61) = 0x811C9DA4;
        // 0x811C9DA4 * 0x01000193 mod 2^32
        //   = (0x811C9DA4 << 24) + 0x811C9DA4 * 0x193  (mod 2^32)
        //   = 0xA4000000 + 0x400C292C = 0xE40C292C.
        assert_eq!(fnv1a32(FNV_OFFSET_BASIS, b"a"), 0xE40C_292C);
        assert_eq!(fnv1a32(FNV_OFFSET_BASIS, b"foobar"), 0xBF9C_F968);
    }

    #[test]
    fn fnv1a32_is_incremental() {
        let whole = fnv1a32(FNV_OFFSET_BASIS, b"foobar");
        let split = fnv1a32(fnv1a32(FNV_OFFSET_BASIS, b"foo"), b"bar");
        assert_eq!(whole, split);
    }

    // Tile (per-address): 07 16 ED FE 02 00 AA AA
    const TILE: [u8; 8] = [0x07, 0x16, 0xED, 0xFE, 0x02, 0x00, 0xAA, 0xAA];
    const ADDR_A: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];
    const ADDR_B: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];

    #[test]
    fn address_basis_depends_on_address() {
        let salt = SessionSalt::new([1; 16]);
        let c = classify(&TILE).unwrap();
        assert_eq!(CorrelationKey::basis_for(&c), KeyBasis::Address);
        let a = CorrelationKey::derive(&salt, &c, &ADDR_A);
        let a2 = CorrelationKey::derive(&salt, &c, &ADDR_A);
        let b = CorrelationKey::derive(&salt, &c, &ADDR_B);
        assert_eq!(a, a2);
        assert_ne!(a, b);
    }

    #[test]
    fn salt_changes_key() {
        let c = classify(&TILE).unwrap();
        let k1 = CorrelationKey::derive(&SessionSalt::new([1; 16]), &c, &ADDR_A);
        let k2 = CorrelationKey::derive(&SessionSalt::new([2; 16]), &c, &ADDR_A);
        assert_ne!(k1, k2);
    }

    #[test]
    fn debug_redacts_salt() {
        let s = std::format!("{:?}", SessionSalt::new([0x42; 16]));
        assert_eq!(s, "SessionSalt(<redacted>)");
    }

    #[test]
    fn key_formatting() {
        let k = CorrelationKey::from_raw(0x0000_ABCD);
        assert_eq!(std::format!("{k:?}"), "CorrelationKey(0x0000abcd)");
        assert_eq!(std::format!("{k}"), "0000abcd");
        assert_eq!(k.value(), 0xABCD);
    }
}
