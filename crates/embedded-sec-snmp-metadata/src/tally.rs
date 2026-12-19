//! Bounded counters across many observed messages (for example the
//! distribution of non-zero `error-status` values).

use crate::{Error, ErrorStatus, Message, PduFields, PduType, SecurityLevel, Version};

/// Saturating `u32` counters over observed messages.
///
/// Size: 33 × 4 bytes (estimate). All counters saturate at `u32::MAX`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Tally {
    /// Messages that parsed successfully.
    pub parsed: u32,
    /// Messages that failed to parse.
    pub malformed: u32,
    /// SNMPv1 messages.
    pub v1: u32,
    /// SNMPv2c messages.
    pub v2c: u32,
    /// SNMPv3 messages.
    pub v3: u32,
    /// Messages with an unknown version.
    pub unknown_version: u32,
    /// Messages whose community matched a known-default string.
    pub known_default_community: u32,
    /// SetRequest PDUs.
    pub set_requests: u32,
    /// GetBulkRequest PDUs.
    pub bulk_requests: u32,
    /// SNMPv3 noAuthNoPriv messages.
    pub v3_no_auth_no_priv: u32,
    /// SNMPv3 authNoPriv messages.
    pub v3_auth_no_priv: u32,
    /// SNMPv3 authPriv messages.
    pub v3_auth_priv: u32,
    /// SNMPv3 messages with privFlag but no authFlag.
    pub v3_priv_without_auth: u32,
    /// PDUs whose `error-status` is not an assigned value.
    pub error_status_unknown: u32,
    error_status: [u32; ErrorStatus::KNOWN_COUNT],
}

impl Tally {
    /// All counters zero.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            parsed: 0,
            malformed: 0,
            v1: 0,
            v2c: 0,
            v3: 0,
            unknown_version: 0,
            known_default_community: 0,
            set_requests: 0,
            bulk_requests: 0,
            v3_no_auth_no_priv: 0,
            v3_auth_no_priv: 0,
            v3_auth_priv: 0,
            v3_priv_without_auth: 0,
            error_status_unknown: 0,
            error_status: [0; ErrorStatus::KNOWN_COUNT],
        }
    }

    /// Records a successfully parsed message.
    pub fn observe(&mut self, message: &Message<'_>) {
        bump(&mut self.parsed);
        match message.version() {
            Version::V1 => bump(&mut self.v1),
            Version::V2c => bump(&mut self.v2c),
            Version::V3 => bump(&mut self.v3),
            Version::Unknown(_) => bump(&mut self.unknown_version),
        }
        if message
            .community()
            .is_some_and(|community| community.matches_known_default())
        {
            bump(&mut self.known_default_community);
        }
        if let Some(v3) = message.v3() {
            match v3.flags().security_level() {
                SecurityLevel::NoAuthNoPriv => bump(&mut self.v3_no_auth_no_priv),
                SecurityLevel::AuthNoPriv => bump(&mut self.v3_auth_no_priv),
                SecurityLevel::AuthPriv => bump(&mut self.v3_auth_priv),
                SecurityLevel::PrivWithoutAuth => bump(&mut self.v3_priv_without_auth),
            }
        }
        if let Some(pdu) = message.pdu() {
            match pdu.pdu_type() {
                PduType::SetRequest => bump(&mut self.set_requests),
                PduType::GetBulkRequest => bump(&mut self.bulk_requests),
                _ => {}
            }
            if let PduFields::Standard { error_status, .. } = pdu.fields() {
                match error_status.known_index() {
                    Some(index) => {
                        if let Some(counter) = self.error_status.get_mut(index) {
                            bump(counter);
                        }
                    }
                    None => bump(&mut self.error_status_unknown),
                }
            }
        }
    }

    /// Records a message that failed to parse.
    pub fn observe_malformed(&mut self, _error: Error) {
        bump(&mut self.malformed);
    }

    /// Records the outcome of [`Message::parse`].
    pub fn observe_result(&mut self, result: &Result<Message<'_>, Error>) {
        match result {
            Ok(message) => self.observe(message),
            Err(error) => self.observe_malformed(*error),
        }
    }

    /// Count of PDUs with `status` (0 for `ErrorStatus::Unknown`; see
    /// [`Tally::error_status_unknown`]).
    #[must_use]
    pub fn error_status_count(&self, status: ErrorStatus) -> u32 {
        status
            .known_index()
            .and_then(|index| self.error_status.get(index).copied())
            .unwrap_or(0)
    }

    /// Counts indexed by error-status code 0..=18 (index 0 is `noError`).
    #[must_use]
    pub const fn error_status_counts(&self) -> &[u32; ErrorStatus::KNOWN_COUNT] {
        &self.error_status
    }

    /// Sum of PDUs with a non-zero (assigned or unknown) error-status.
    #[must_use]
    pub fn non_zero_error_status_total(&self) -> u32 {
        self.error_status
            .iter()
            .skip(1)
            .fold(self.error_status_unknown, |acc, &count| acc.saturating_add(count))
    }
}

impl Default for Tally {
    fn default() -> Self {
        Self::new()
    }
}

fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_counts() {
        let mut tally = Tally::new();
        tally.observe_malformed(Error::Truncated);
        tally.observe_result(&Err(Error::IndefiniteLength));
        assert_eq!(tally.malformed, 2);
        assert_eq!(tally.parsed, 0);
    }

    #[test]
    fn saturates() {
        let mut tally = Tally::new();
        tally.malformed = u32::MAX;
        tally.observe_malformed(Error::Truncated);
        assert_eq!(tally.malformed, u32::MAX);
    }

    #[test]
    fn unknown_status_count_is_zero() {
        let tally = Tally::new();
        assert_eq!(tally.error_status_count(ErrorStatus::Unknown(99)), 0);
        assert_eq!(tally.non_zero_error_status_total(), 0);
    }
}
