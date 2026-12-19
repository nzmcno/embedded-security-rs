//! Caller-supplied audit policy. Nothing here names vendors or products; all
//! UUID lists come from the caller.

use crate::Uuid;

/// Audit policy.
///
/// Start from [`Policy::new`] (secure defaults, empty lists) and set the lists
/// that describe the device under review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy<'a> {
    /// Characteristic UUIDs whose values are sensitive.
    pub sensitive_characteristics: &'a [Uuid],
    /// Services whose characteristics are all sensitive.
    pub sensitive_services: &'a [Uuid],
    /// Services to flag for manual review when present (for example update
    /// or DFU services the caller knows about).
    pub review_services: &'a [Uuid],
    /// Minimum acceptable encryption key size in octets (default 16).
    pub min_key_size: u8,
    /// Sensitive access must require authentication (default `true`).
    pub require_authentication_for_sensitive: bool,
    /// Sensitive access must require authorization (default `false`).
    pub require_authorization_for_sensitive: bool,
    /// Flag Write Without Response / Authenticated Signed Writes on sensitive
    /// characteristics (default `true`).
    pub flag_write_without_response_on_sensitive: bool,
    /// Flag the Broadcast property on sensitive characteristics (default
    /// `true`).
    pub flag_broadcast_on_sensitive: bool,
    /// Flag any writable characteristic whose writes do not require
    /// encryption, sensitive or not (default `false`).
    pub flag_unencrypted_writes: bool,
}

impl<'a> Policy<'a> {
    /// Secure defaults with empty UUID lists.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sensitive_characteristics: &[],
            sensitive_services: &[],
            review_services: &[],
            min_key_size: 16,
            require_authentication_for_sensitive: true,
            require_authorization_for_sensitive: false,
            flag_write_without_response_on_sensitive: true,
            flag_broadcast_on_sensitive: true,
            flag_unencrypted_writes: false,
        }
    }

    /// Sets the sensitive characteristic list.
    #[must_use]
    pub const fn with_sensitive_characteristics(mut self, list: &'a [Uuid]) -> Self {
        self.sensitive_characteristics = list;
        self
    }

    /// Sets the sensitive service list.
    #[must_use]
    pub const fn with_sensitive_services(mut self, list: &'a [Uuid]) -> Self {
        self.sensitive_services = list;
        self
    }

    /// Sets the review service list.
    #[must_use]
    pub const fn with_review_services(mut self, list: &'a [Uuid]) -> Self {
        self.review_services = list;
        self
    }

    /// Sets the minimum key size.
    #[must_use]
    pub const fn with_min_key_size(mut self, octets: u8) -> Self {
        self.min_key_size = octets;
        self
    }

    /// `true` if the characteristic (or its service) is listed as sensitive.
    #[must_use]
    pub fn is_sensitive(&self, characteristic: Uuid, service: Uuid) -> bool {
        characteristic.is_in(self.sensitive_characteristics) || service.is_in(self.sensitive_services)
    }
}

impl Default for Policy<'_> {
    fn default() -> Self {
        Self::new()
    }
}
