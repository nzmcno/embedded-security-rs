//! Typed findings produced by [`crate::Inventory::observe`].

use core::fmt;

/// Severity of a finding. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Informational; often benign.
    Info,
    /// Low.
    Low,
    /// Medium.
    Medium,
    /// High.
    High,
}

/// How a finding should be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FindingClass {
    /// The data violates a MUST/SHOULD of RFC 6762/6763.
    Malformed,
    /// Legal, but matched an explicit caller policy.
    Policy,
    /// Heuristic or resource observation; may be benign.
    Advisory,
}

/// What was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// OPCODE was not zero; the message was ignored (RFC 6762 §18.3).
    NonZeroOpcode(u8),
    /// RCODE was not zero; the message was ignored (RFC 6762 §18.11).
    NonZeroRcode(u8),
    /// DNS message longer than 9000 octets (RFC 6762 §17; the RFC limit also
    /// counts IP and UDP headers, so this check is slightly lenient).
    OversizedMessage,
    /// A name is outside the mDNS link-local scopes (`.local`,
    /// `254.169.in-addr.arpa`, `8.e.f.ip6.arpa`..`b.e.f.ip6.arpa`;
    /// RFC 6762 §3, §4). Only reported when the policy asks for it.
    NameNotLocal,
    /// RDLENGTH above the policy maximum.
    OversizedRecord {
        /// Raw record type.
        rtype: u16,
        /// RDLENGTH.
        rdata_len: u16,
    },
    /// TXT RDATA empty or its strings do not exactly fill it
    /// (RFC 6763 §6.1, RFC 1035 §3.3.14).
    MalformedTxt,
    /// A TXT key is empty or contains bytes outside printable US-ASCII or
    /// `=` (RFC 6763 §6.4). Reported once per record.
    InvalidTxtKey,
    /// A TXT key matched entry `watch_index` of the caller's watchlist.
    /// Reported once per key per record.
    WatchlistedTxtKey {
        /// Index into [`crate::MdnsPolicy::txt_key_watchlist`].
        watch_index: u8,
    },
    /// A live instance received SRV data with a different target or port
    /// (possible name conflict or spoofing, RFC 6762 §9). Advisory.
    ConflictingSrv {
        /// Cache-flush bit of the new SRV record.
        cache_flush: bool,
    },
    /// A name did not fit the inventory's fixed capacity; not stored.
    NameExceedsCapacity,
    /// The inventory (instances or service types) is full; not stored.
    InventoryFull,
}

impl FindingKind {
    /// Default severity.
    pub fn severity(&self) -> Severity {
        match self {
            Self::NonZeroOpcode(_) | Self::NonZeroRcode(_) => Severity::Low,
            Self::OversizedMessage | Self::OversizedRecord { .. } => Severity::Low,
            Self::NameNotLocal => Severity::Low,
            Self::MalformedTxt | Self::InvalidTxtKey => Severity::Low,
            Self::WatchlistedTxtKey { .. } => Severity::Medium,
            Self::ConflictingSrv { .. } => Severity::Medium,
            Self::NameExceedsCapacity | Self::InventoryFull => Severity::Info,
        }
    }

    /// Classification.
    pub fn class(&self) -> FindingClass {
        match self {
            Self::NonZeroOpcode(_)
            | Self::NonZeroRcode(_)
            | Self::OversizedMessage
            | Self::MalformedTxt
            | Self::InvalidTxtKey => FindingClass::Malformed,
            Self::NameNotLocal | Self::OversizedRecord { .. } | Self::WatchlistedTxtKey { .. } => {
                FindingClass::Policy
            }
            Self::ConflictingSrv { .. } | Self::NameExceedsCapacity | Self::InventoryFull => {
                FindingClass::Advisory
            }
        }
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NonZeroOpcode(_) => "MDNS-NONZERO-OPCODE",
            Self::NonZeroRcode(_) => "MDNS-NONZERO-RCODE",
            Self::OversizedMessage => "MDNS-OVERSIZED-MESSAGE",
            Self::NameNotLocal => "MDNS-NAME-NOT-LOCAL",
            Self::OversizedRecord { .. } => "MDNS-OVERSIZED-RECORD",
            Self::MalformedTxt => "MDNS-MALFORMED-TXT",
            Self::InvalidTxtKey => "MDNS-INVALID-TXT-KEY",
            Self::WatchlistedTxtKey { .. } => "MDNS-WATCHLISTED-TXT-KEY",
            Self::ConflictingSrv { .. } => "MDNS-CONFLICTING-SRV",
            Self::NameExceedsCapacity => "MDNS-NAME-EXCEEDS-CAPACITY",
            Self::InventoryFull => "MDNS-INVENTORY-FULL",
        }
    }
}

/// Where in the message a finding applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Location {
    /// The message as a whole.
    Message,
    /// Question by zero-based index.
    Question(u16),
    /// Record by zero-based index across all record sections.
    Record(u32),
}

/// A finding with its location. Carries no payload bytes or names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Where.
    pub location: Location,
}

impl Finding {
    /// Creates a finding.
    pub const fn new(kind: FindingKind, location: Location) -> Self {
        Self { kind, location }
    }

    /// Shortcut for `self.kind.severity()`.
    pub fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.code())?;
        match self.location {
            Location::Message => Ok(()),
            Location::Question(i) => write!(f, " (question {i})"),
            Location::Record(i) => write!(f, " (record {i})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_contains_code_and_location() {
        let f = Finding::new(FindingKind::ConflictingSrv { cache_flush: true }, Location::Record(3));
        assert_eq!(f.to_string(), "MDNS-CONFLICTING-SRV (record 3)");
        assert_eq!(f.severity(), Severity::Medium);
        assert_eq!(f.kind.class(), FindingClass::Advisory);
    }

    #[test]
    fn severity_order() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Medium < Severity::High);
    }
}
