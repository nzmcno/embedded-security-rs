//! Caller-supplied pairing policy.

use crate::model::SecurityLevel;

/// Pairing policy.
///
/// [`Policy::new`] is strict: LE security mode 1 level 4 (Secure Connections,
/// authenticated, 16-octet key), no Just Works, OOB treated as
/// unauthenticated unless the caller vouches for the OOB channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Minimum acceptable LE security mode 1 level (default Level 4).
    pub minimum_level: SecurityLevel,
    /// Minimum acceptable negotiated key size in octets (default 16).
    pub minimum_key_size: u8,
    /// Accept Just Works without raising its severity (default `false`).
    pub allow_just_works: bool,
    /// Require bonding (default `false`; otherwise "no bonding" is Info).
    pub require_bonding: bool,
    /// Treat Out of Band pairing as authenticated, i.e. the caller knows the
    /// OOB channel resists eavesdropping (default `false`; Core Vol 3 Part H
    /// §2.3.5.1 requires unknown OOB protection to be treated as
    /// unauthenticated).
    pub assume_oob_authenticated: bool,
}

impl Policy {
    /// Strict defaults (see type docs).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            minimum_level: SecurityLevel::Level4,
            minimum_key_size: 16,
            allow_just_works: false,
            require_bonding: false,
            assume_oob_authenticated: false,
        }
    }

    /// Sets the minimum level.
    #[must_use]
    pub const fn with_minimum_level(mut self, level: SecurityLevel) -> Self {
        self.minimum_level = level;
        self
    }

    /// Sets the minimum key size in octets.
    #[must_use]
    pub const fn with_minimum_key_size(mut self, octets: u8) -> Self {
        self.minimum_key_size = octets;
        self
    }

    /// Sets whether Just Works is acceptable.
    #[must_use]
    pub const fn with_allow_just_works(mut self, allow: bool) -> Self {
        self.allow_just_works = allow;
        self
    }

    /// Sets whether bonding is required.
    #[must_use]
    pub const fn with_require_bonding(mut self, require: bool) -> Self {
        self.require_bonding = require;
        self
    }

    /// Sets the OOB channel assumption.
    #[must_use]
    pub const fn with_assume_oob_authenticated(mut self, assume: bool) -> Self {
        self.assume_oob_authenticated = assume;
        self
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_strict() {
        let p = Policy::new();
        assert_eq!(p.minimum_level, SecurityLevel::Level4);
        assert_eq!(p.minimum_key_size, 16);
        assert!(!p.allow_just_works);
        assert!(!p.require_bonding);
        assert!(!p.assume_oob_authenticated);
        assert_eq!(Policy::default(), p);
    }

    #[test]
    fn builders() {
        let p = Policy::new()
            .with_minimum_level(SecurityLevel::Level2)
            .with_minimum_key_size(7)
            .with_allow_just_works(true)
            .with_require_bonding(true)
            .with_assume_oob_authenticated(true);
        assert_eq!(p.minimum_level, SecurityLevel::Level2);
        assert_eq!(p.minimum_key_size, 7);
        assert!(p.allow_just_works && p.require_bonding && p.assume_oob_authenticated);
    }
}
