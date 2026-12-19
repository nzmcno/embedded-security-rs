//! Constant-time comparison of a community string against caller-supplied
//! known-default strings, using `subtle` (RustCrypto ecosystem).
//!
//! Every candidate is compared (no early exit on a match). `subtle`'s slice
//! comparison returns early only when the *lengths* differ; the community
//! length is already exposed as metadata, so this leaks nothing further.

use subtle::{Choice, ConstantTimeEq};

/// Whether `community` equals any entry of `candidates`.
pub(crate) fn matches_any(community: &[u8], candidates: &[&[u8]]) -> bool {
    let mut found = Choice::from(0u8);
    for candidate in candidates {
        found |= candidate.ct_eq(community);
    }
    bool::from(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFAULTS: &[&[u8]] = &[b"public", b"private"];

    #[test]
    fn matches_listed_entries() {
        assert!(matches_any(b"public", DEFAULTS));
        assert!(matches_any(b"private", DEFAULTS));
    }

    #[test]
    fn rejects_near_misses() {
        assert!(!matches_any(b"publi", DEFAULTS));
        assert!(!matches_any(b"publicc", DEFAULTS));
        assert!(!matches_any(b"Public", DEFAULTS));
        assert!(!matches_any(b"", DEFAULTS));
    }

    #[test]
    fn empty_list_never_matches() {
        assert!(!matches_any(b"public", &[]));
    }

    #[test]
    fn empty_candidate_matches_empty_community() {
        assert!(matches_any(b"", &[b""]));
    }
}
