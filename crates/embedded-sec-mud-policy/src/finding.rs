//! Findings about the MUD file itself.

use core::fmt;

use crate::acl::{Defect, Direction};
use crate::evaluate::EntryRef;
use crate::file::Limit;

/// How serious a [`Finding`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// A hint, or a recommendation of the RFC that is not followed.
    Info,
    /// Deserves a decision by the administrator.
    Warning,
    /// The file breaks a rule, or a part of it cannot be used.
    Error,
}

/// One result of [`crate::MudFile::analyze`]. Indices are zero-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding<'a> {
    /// `mud-version` is not 1 (RFC 8520 section 3.1). Flows are not evaluated.
    UnsupportedVersion {
        /// The version found.
        version: u32,
    },
    /// The MUD URL does not use `https` (section 1.5).
    MudUrlNotHttps,
    /// The MUD URL contains characters that are not allowed, or its authority is not usable; see
    /// [`mud_url_authority`](crate::mud_url_authority).
    MudUrlInvalid,
    /// `last-update` is not a `yang:date-and-time` (section 3.4).
    InvalidLastUpdate,
    /// `cache-validity` is outside 1 to 168 hours (sections 3.5 and 7).
    CacheValidityOutOfRange {
        /// The value found.
        hours: u32,
    },
    /// `cache-validity` is below the recommended 24 hours (section 3.5).
    CacheValidityShort {
        /// The value found.
        hours: u32,
    },
    /// `is-supported` is false: the manufacturer will not update the device or this file any
    /// more (section 3.6).
    NotSupported,
    /// `systeminfo` is longer than 60 characters (section 3.7).
    SystemInfoTooLong,
    /// There is no `mud-signature`, so the signature that section 13 requires cannot be
    /// found through the file.
    SignatureMissing,
    /// The signature reference is not a usable `https` URL. This crate's own hint.
    SignatureNotHttps,
    /// The signature is stored under another authority than the MUD URL. The RFC allows it;
    /// check that it is intended. This crate's own hint.
    SignatureOtherAuthority,
    /// The file uses an extension that this crate does not evaluate (sections 3.9 and 14).
    ExtensionNotEvaluated {
        /// Name of the extension.
        name: &'a str,
    },
    /// The file exceeds a size limit of this crate. Policies and access lists were not
    /// examined, and flows are not evaluated.
    LimitExceeded {
        /// The limit.
        limit: Limit,
    },
    /// A policy has no entries, so only the defaults apply (section 3.3): it refers to no access
    /// list, or only to lists without entries.
    EmptyPolicy {
        /// The policy.
        direction: Direction,
    },
    /// A policy refers to an access list that does not exist.
    MissingAcl {
        /// The policy.
        direction: Direction,
        /// The name.
        name: &'a str,
    },
    /// A policy refers to the same name again, without effect.
    RepeatedReference {
        /// The policy.
        direction: Direction,
        /// The name.
        name: &'a str,
    },
    /// This access list has an entry with the opposite effect of an entry in an earlier list of
    /// the same policy, but the order of the references has no defined meaning (RFC 7950
    /// section 7.7.7). If the two entries overlap, which is not examined, another
    /// implementation may decide differently.
    OrderUnspecified {
        /// The policy.
        direction: Direction,
        /// Name of the later access list.
        name: &'a str,
    },
    /// An earlier access list has the same name. References to it are ambiguous.
    DuplicateAclName {
        /// Index of the later access list.
        acl: usize,
    },
    /// No policy refers to this access list.
    UnreferencedAcl {
        /// Index of the access list.
        acl: usize,
    },
    /// The access list type is neither `ipv4-acl-type` nor `ipv6-acl-type` (section 2).
    UnsupportedAclType {
        /// Index of the access list.
        acl: usize,
    },
    /// The criteria of an entry are invalid.
    UnusableEntry {
        /// The entry.
        entry: EntryRef,
        /// What is wrong.
        defect: Defect,
    },
    /// An entry gives a DNS name for the Thing's own side (section 8.2).
    ThingSideDnsName {
        /// The entry.
        entry: EntryRef,
        /// The policy through which it applies.
        direction: Direction,
    },
    /// An entry gives a prefix for the Thing's own side, which the policy already implies
    /// (section 2). A manufacturer cannot know that address.
    ThingSideNetwork {
        /// The entry.
        entry: EntryRef,
        /// The policy through which it applies.
        direction: Direction,
    },
    /// An entry has a match node that is not evaluated.
    UnsupportedMatch {
        /// The entry.
        entry: EntryRef,
        /// Name of the node.
        name: &'a str,
    },
    /// An entry has an action other than accept, drop and reject (section 2).
    UnsupportedAction {
        /// The entry.
        entry: EntryRef,
        /// Name of the action.
        name: &'a str,
    },
    /// An entry uses `reject`, which is treated as `drop` (section 2).
    RejectAction {
        /// The entry.
        entry: EntryRef,
    },
    /// An entry contains an IP prefix, or an IP address in place of a name. Files should use
    /// abstractions or names, and should not be applied automatically if they contain addresses
    /// (section 2).
    IpAddressUsed {
        /// The entry.
        entry: EntryRef,
    },
    /// An entry combines several abstractions, all of which must hold (section 2.1).
    CombinedAbstractions {
        /// The entry.
        entry: EntryRef,
    },
    /// An entry accepts traffic with any peer, without limiting ports or protocol further
    /// than to TCP or UDP. This crate's own criterion. A prefix of at most 3 bits counts as any
    /// peer, and a criterion that more than half of all ports satisfy counts as no limit.
    BroadAccept {
        /// The entry.
        entry: EntryRef,
        /// The policy through which it applies.
        direction: Direction,
    },
    /// An entry accepts traffic with any peer, limited to some ports, ICMP or another
    /// protocol. Legitimate for a server such as a printer. This crate's own criterion.
    AnyRemoteAccept {
        /// The entry.
        entry: EntryRef,
        /// The policy through which it applies.
        direction: Direction,
    },
}

impl Finding<'_> {
    /// Stable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedVersion { .. } => "MUD-001",
            Self::MudUrlNotHttps => "MUD-002",
            Self::MudUrlInvalid => "MUD-003",
            Self::InvalidLastUpdate => "MUD-004",
            Self::CacheValidityOutOfRange { .. } => "MUD-005",
            Self::CacheValidityShort { .. } => "MUD-006",
            Self::NotSupported => "MUD-007",
            Self::SystemInfoTooLong => "MUD-008",
            Self::SignatureMissing => "MUD-009",
            Self::SignatureNotHttps => "MUD-010",
            Self::SignatureOtherAuthority => "MUD-011",
            Self::ExtensionNotEvaluated { .. } => "MUD-012",
            Self::LimitExceeded { .. } => "MUD-013",
            Self::EmptyPolicy { .. } => "MUD-014",
            Self::MissingAcl { .. } => "MUD-015",
            Self::RepeatedReference { .. } => "MUD-016",
            Self::OrderUnspecified { .. } => "MUD-017",
            Self::DuplicateAclName { .. } => "MUD-018",
            Self::UnreferencedAcl { .. } => "MUD-019",
            Self::UnsupportedAclType { .. } => "MUD-020",
            Self::UnusableEntry { .. } => "MUD-021",
            Self::ThingSideDnsName { .. } => "MUD-022",
            Self::ThingSideNetwork { .. } => "MUD-023",
            Self::UnsupportedMatch { .. } => "MUD-024",
            Self::UnsupportedAction { .. } => "MUD-025",
            Self::RejectAction { .. } => "MUD-026",
            Self::IpAddressUsed { .. } => "MUD-027",
            Self::CombinedAbstractions { .. } => "MUD-028",
            Self::BroadAccept { .. } => "MUD-029",
            Self::AnyRemoteAccept { .. } => "MUD-030",
        }
    }

    /// Severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::UnsupportedVersion { .. }
            | Self::MudUrlNotHttps
            | Self::MudUrlInvalid
            | Self::CacheValidityOutOfRange { .. }
            | Self::LimitExceeded { .. }
            | Self::MissingAcl { .. }
            | Self::DuplicateAclName { .. }
            | Self::UnsupportedAclType { .. }
            | Self::UnusableEntry { .. }
            | Self::ThingSideDnsName { .. } => Severity::Error,
            Self::InvalidLastUpdate
            | Self::NotSupported
            | Self::SignatureMissing
            | Self::SignatureNotHttps
            | Self::ExtensionNotEvaluated { .. }
            | Self::EmptyPolicy { .. }
            | Self::OrderUnspecified { .. }
            | Self::UnreferencedAcl { .. }
            | Self::ThingSideNetwork { .. }
            | Self::UnsupportedMatch { .. }
            | Self::UnsupportedAction { .. }
            | Self::IpAddressUsed { .. }
            | Self::BroadAccept { .. } => Severity::Warning,
            Self::CacheValidityShort { .. }
            | Self::SystemInfoTooLong
            | Self::SignatureOtherAuthority
            | Self::RepeatedReference { .. }
            | Self::RejectAction { .. }
            | Self::CombinedAbstractions { .. }
            | Self::AnyRemoteAccept { .. } => Severity::Info,
        }
    }
}

impl fmt::Display for Finding<'_> {
    /// Code and message. Names from the MUD file are quoted and escaped.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::UnsupportedVersion { version } => write!(f, "unsupported mud version {version}"),
            Self::MudUrlNotHttps => f.write_str("mud url does not use https"),
            Self::MudUrlInvalid => f.write_str("mud url has no usable authority"),
            Self::InvalidLastUpdate => f.write_str("last-update is not a valid date and time"),
            Self::CacheValidityOutOfRange { hours } => {
                write!(f, "cache-validity of {hours} hours is outside 1 to 168")
            }
            Self::CacheValidityShort { hours } => {
                write!(f, "cache-validity of {hours} hours is below the recommended 24")
            }
            Self::NotSupported => f.write_str("the manufacturer no longer supports the device"),
            Self::SystemInfoTooLong => f.write_str("systeminfo is longer than 60 characters"),
            Self::SignatureMissing => f.write_str("no reference to a signature"),
            Self::SignatureNotHttps => f.write_str("signature reference is not a usable https url"),
            Self::SignatureOtherAuthority => {
                f.write_str("signature is stored under another authority than the mud url")
            }
            Self::ExtensionNotEvaluated { name } => {
                write!(f, "extension {name:?} is not evaluated")
            }
            Self::LimitExceeded { limit } => write!(f, "file too large: {limit}"),
            Self::EmptyPolicy { direction } => {
                write!(f, "{} policy has no entries", direction.as_str())
            }
            Self::MissingAcl { direction, name } => write!(
                f,
                "{} policy refers to missing access list {name:?}",
                direction.as_str()
            ),
            Self::RepeatedReference { direction, name } => write!(
                f,
                "{} policy refers to access list {name:?} more than once",
                direction.as_str()
            ),
            Self::OrderUnspecified { direction, name } => write!(
                f,
                "{} policy: access list {name:?} may contradict an earlier one, the order is undefined",
                direction.as_str()
            ),
            Self::DuplicateAclName { acl } => {
                write!(f, "access list {acl} has the name of an earlier one")
            }
            Self::UnreferencedAcl { acl } => write!(f, "access list {acl} is not used"),
            Self::UnsupportedAclType { acl } => {
                write!(f, "access list {acl} has an unsupported type")
            }
            Self::UnusableEntry { entry, defect } => write!(f, "{entry}: {}", defect.describe()),
            Self::ThingSideDnsName { entry, direction } => write!(
                f,
                "{entry}: dns name for the thing's own side in {} policy",
                direction.as_str()
            ),
            Self::ThingSideNetwork { entry, direction } => write!(
                f,
                "{entry}: ip prefix for the thing's own side in {} policy",
                direction.as_str()
            ),
            Self::UnsupportedMatch { entry, name } => {
                write!(f, "{entry}: match {name:?} is not evaluated")
            }
            Self::UnsupportedAction { entry, name } => {
                write!(f, "{entry}: action {name:?} is not supported")
            }
            Self::RejectAction { entry } => write!(f, "{entry}: reject is treated as drop"),
            Self::IpAddressUsed { entry } => {
                write!(f, "{entry}: ip address or prefix instead of an abstraction or name")
            }
            Self::CombinedAbstractions { entry } => {
                write!(f, "{entry}: combines several abstractions")
            }
            Self::BroadAccept { entry, direction } => write!(
                f,
                "{entry}: accepts all or most peers on all or most ports in {} policy",
                direction.as_str()
            ),
            Self::AnyRemoteAccept { entry, direction } => write!(
                f,
                "{entry}: accepts all or most peers for a limited service in {} policy",
                direction.as_str()
            ),
        }
    }
}
