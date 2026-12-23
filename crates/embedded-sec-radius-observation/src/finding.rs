//! Findings with a stable code, a severity and the documents behind them.

use core::fmt;

use crate::context::Exposure;
use crate::packet::{AttributeId, Code};
use crate::{Error, Identifiers, Identity};

/// The Internet-Draft that [`Basis::draft`] refers to. It is a work in progress
/// of the IETF working group RADEXT and not an RFC.
pub const DRAFT: &str = "draft-ietf-radext-deprecating-radius-10";

/// How serious a finding is. The values are this crate's own judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Context, often normal.
    Info,
    /// Worth knowing, or a packet that could not be judged.
    Low,
    /// A weakness.
    Medium,
    /// A weakness with a known practical attack.
    High,
}

/// Documents whose requirement or recommendation the packet does not meet.
///
/// If both are `None`, the finding is this crate's own judgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Basis {
    /// Published RFC with section.
    pub rfc: Option<&'static str>,
    /// Section of [`DRAFT`].
    pub draft: Option<&'static str>,
}

impl Basis {
    const OWN: Self = Self {
        rfc: None,
        draft: None,
    };

    const fn rfc(rfc: &'static str) -> Self {
        Self {
            rfc: Some(rfc),
            draft: None,
        }
    }

    const fn draft(section: &'static str) -> Self {
        Self {
            rfc: None,
            draft: Some(section),
        }
    }

    const fn both(rfc: &'static str, section: &'static str) -> Self {
        Self {
            rfc: Some(rfc),
            draft: Some(section),
        }
    }

    /// True if no document is behind the finding.
    #[must_use]
    pub const fn is_own_judgement(&self) -> bool {
        self.rfc.is_none() && self.draft.is_none()
    }
}

/// Authentication method other than EAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Method {
    /// User-Password.
    UserPassword,
    /// CHAP-Password.
    Chap,
    /// ARAP.
    Arap,
    /// HTTP or SIP Digest.
    Digest,
    /// MS-CHAP version 1 or 2, directly in RADIUS.
    MsChap,
}

/// Attribute named by a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Item {
    /// User-Name (1).
    UserName,
    /// User-Password (2).
    UserPassword,
    /// CHAP-Password (3).
    ChapPassword,
    /// EAP-Message (79).
    EapMessage,
    /// Tunnel-Password (69).
    TunnelPassword,
    /// MPPE keys of Microsoft (vendor 311, types 12, 16, 17).
    MppeKey,
    /// Digest-HA1 (121).
    DigestHa1,
    /// PKM-Auth-Key (143).
    PkmAuthKey,
}

impl fmt::Display for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UserName => "User-Name",
            Self::UserPassword => "User-Password",
            Self::ChapPassword => "CHAP-Password",
            Self::EapMessage => "EAP-Message",
            Self::TunnelPassword => "Tunnel-Password",
            Self::MppeKey => "Microsoft MPPE key",
            Self::DigestHa1 => "Digest-HA1",
            Self::PkmAuthKey => "PKM-Auth-Key",
        })
    }
}

/// Something about a packet that the operator should know.
///
/// A finding shows a configuration that allows an attack, not that one takes
/// place. It holds numbers and flags, never the value of an attribute.
///
/// "Present" for a Message-Authenticator always means: with a length of 18.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding {
    /// The packet cannot be read. Nothing else is known about it.
    Malformed(Error),
    /// Bytes follow the packet. Receivers ignore them.
    TrailingBytes {
        /// How many.
        count: usize,
    },
    /// The packet is longer than the 4096 bytes of RFC 2865.
    Oversize {
        /// Length of the packet.
        length: usize,
    },
    /// The crate has no rules for this packet type. Missing findings mean
    /// nothing here.
    CodeNotAssessed {
        /// Value of the code field.
        code: u8,
    },
    /// The packet type travels in the other direction.
    WrongDirection {
        /// Packet type.
        code: Code,
    },
    /// The packet type belongs to another RADIUS port.
    UnexpectedPort {
        /// Packet type.
        code: Code,
        /// Port of the side that serves the request.
        port: u16,
    },
    /// RADIUS without TLS or DTLS.
    PlainTransport {
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// Access-Request without Message-Authenticator and without EAP. An attacker
    /// can change it unnoticed, which is the first step of CVE-2024-3596.
    RequestWithoutMessageAuthenticator {
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// Response to an Access-Request without Message-Authenticator and without
    /// EAP. It can be the result of CVE-2024-3596, or make that attack possible.
    ///
    /// A Protocol-Error is always taken for such a response, although it can
    /// answer another request.
    ResponseWithoutMessageAuthenticator {
        /// Packet type.
        code: Code,
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// The response has a Message-Authenticator, but not as first attribute.
    /// That does not stop CVE-2024-3596 at a client that accepts responses
    /// without the attribute.
    ResponseMessageAuthenticatorNotFirst {
        /// Packet type.
        code: Code,
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// The Access-Request has a Message-Authenticator, but not as first
    /// attribute. This makes no difference to security.
    RequestMessageAuthenticatorNotFirst,
    /// EAP-Message without Message-Authenticator. Receivers should discard the
    /// packet. Not given for Accounting-Request, where both are forbidden and
    /// [`Misplaced`](Self::Misplaced) says so.
    EapWithoutMessageAuthenticator {
        /// Packet type.
        code: Code,
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// More than one Message-Authenticator.
    MessageAuthenticatorRepeated {
        /// How many, whatever their length.
        count: u16,
    },
    /// A Message-Authenticator with a length other than 18. It counts as
    /// missing.
    MessageAuthenticatorLength {
        /// How many.
        count: u16,
    },
    /// A Message-Authenticator in RADIUS/1.1, where it must not be sent.
    MessageAuthenticatorNotAllowed,
    /// Proxy-State without Message-Authenticator, in an Access-Request or a
    /// response to one. The known attack adds Proxy-State to the request. A forged
    /// response can do without it, so its absence there proves nothing. Proxies
    /// send it for good reason, access points and switches never do.
    ProxyStateWithoutMessageAuthenticator {
        /// Packet type.
        code: Code,
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// Status-Server without Message-Authenticator.
    StatusServerWithoutMessageAuthenticator,
    /// CoA-Request or Disconnect-Request without Message-Authenticator. The RFC
    /// allows that; the authenticator of these packets depends on the secret.
    DynamicAuthorizationWithoutMessageAuthenticator {
        /// Packet type.
        code: Code,
    },
    /// CoA-Request or Disconnect-Request without Event-Timestamp, so that it can
    /// be replayed later.
    DynamicAuthorizationWithoutTimestamp {
        /// Packet type.
        code: Code,
    },
    /// Attributes of a password method are present.
    WeakMethod {
        /// The method.
        method: Method,
        /// What is known about the protection.
        exposure: Exposure,
    },
    /// Access-Request with more than one of User-Password, CHAP-Password,
    /// ARAP-Password and EAP-Message.
    MixedMethods,
    /// Access-Request without any method this crate knows.
    NoKnownMethod,
    /// A key or tunnel password is present and nothing is known to protect the
    /// packet but the means of RADIUS, if any.
    ///
    /// PKM-Auth-Key is encrypted for the subscriber station (RFC 5904 section
    /// 3.7). It cannot be read on the way, but it can be replaced.
    KeyExposed {
        /// The attribute.
        item: Item,
    },
    /// An attribute in a packet type that must not carry it.
    Misplaced {
        /// The attribute.
        item: Item,
        /// Packet type.
        code: Code,
    },
    /// User-Name is readable and [`Identity::NotAnonymised`] or
    /// [`Identity::Unknown`].
    IdentityVisible {
        /// Form of the name.
        identity: Identity,
    },
    /// Other identifying attributes are readable.
    IdentifiersVisible(Identifiers),
    /// An attribute that may occur once occurs several times. Receivers differ
    /// in which one they use.
    Repeated {
        /// The attribute.
        item: Item,
        /// How many.
        count: u16,
    },
    /// Attributes with a wrong format. They may hide what other findings report.
    InvalidAttributes {
        /// How many.
        count: u16,
        /// The first.
        first: Option<AttributeId>,
    },
    /// Attribute types without an IANA assignment.
    UnassignedAttributes {
        /// How many.
        count: u16,
        /// The first.
        first: Option<AttributeId>,
    },
    /// Vendor attributes without a table in this crate. They can carry passwords
    /// and keys.
    VendorNotAssessed {
        /// How many.
        count: u16,
        /// Vendor number of the first.
        first_vendor: Option<u32>,
    },
}

/// `severity` where others can reach the packet, `Low` where the caller named a
/// protection.
const fn if_exposed(exposure: Exposure, severity: Severity) -> Severity {
    if exposure.is_exposed() {
        severity
    } else {
        Severity::Low
    }
}

impl Finding {
    /// Stable code for logs and filters.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "RADIUS-MALFORMED",
            Self::TrailingBytes { .. } => "RADIUS-TRAILING-BYTES",
            Self::Oversize { .. } => "RADIUS-OVERSIZE",
            Self::CodeNotAssessed { .. } => "RADIUS-CODE-NOT-ASSESSED",
            Self::WrongDirection { .. } => "RADIUS-DIRECTION",
            Self::UnexpectedPort { .. } => "RADIUS-PORT",
            Self::PlainTransport { .. } => "RADIUS-PLAIN-TRANSPORT",
            Self::RequestWithoutMessageAuthenticator { .. } => "RADIUS-REQUEST-NO-MA",
            Self::ResponseWithoutMessageAuthenticator { .. } => "RADIUS-RESPONSE-NO-MA",
            Self::ResponseMessageAuthenticatorNotFirst { .. } => "RADIUS-RESPONSE-MA-NOT-FIRST",
            Self::RequestMessageAuthenticatorNotFirst => "RADIUS-REQUEST-MA-NOT-FIRST",
            Self::EapWithoutMessageAuthenticator { .. } => "RADIUS-EAP-NO-MA",
            Self::MessageAuthenticatorRepeated { .. } => "RADIUS-MA-REPEATED",
            Self::MessageAuthenticatorLength { .. } => "RADIUS-MA-LENGTH",
            Self::MessageAuthenticatorNotAllowed => "RADIUS-MA-NOT-ALLOWED",
            Self::ProxyStateWithoutMessageAuthenticator { .. } => "RADIUS-PROXY-STATE-NO-MA",
            Self::StatusServerWithoutMessageAuthenticator => "RADIUS-STATUS-NO-MA",
            Self::DynamicAuthorizationWithoutMessageAuthenticator { .. } => "RADIUS-COA-NO-MA",
            Self::DynamicAuthorizationWithoutTimestamp { .. } => "RADIUS-COA-NO-TIMESTAMP",
            Self::WeakMethod { method, .. } => match method {
                Method::UserPassword => "RADIUS-METHOD-PASSWORD",
                Method::Chap => "RADIUS-METHOD-CHAP",
                Method::Arap => "RADIUS-METHOD-ARAP",
                Method::Digest => "RADIUS-METHOD-DIGEST",
                Method::MsChap => "RADIUS-METHOD-MSCHAP",
            },
            Self::MixedMethods => "RADIUS-METHOD-MIXED",
            Self::NoKnownMethod => "RADIUS-METHOD-NONE",
            Self::KeyExposed { .. } => "RADIUS-KEY-EXPOSED",
            Self::Misplaced { .. } => "RADIUS-MISPLACED",
            Self::IdentityVisible { .. } => "RADIUS-IDENTITY-VISIBLE",
            Self::IdentifiersVisible(_) => "RADIUS-IDENTIFIERS",
            Self::Repeated { .. } => "RADIUS-ATTRIBUTE-REPEATED",
            Self::InvalidAttributes { .. } => "RADIUS-ATTRIBUTE-INVALID",
            Self::UnassignedAttributes { .. } => "RADIUS-ATTRIBUTE-UNKNOWN",
            Self::VendorNotAssessed { .. } => "RADIUS-VENDOR-NOT-ASSESSED",
        }
    }

    /// Severity, in this crate's own judgement.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::PlainTransport { exposure } => match exposure {
                Exposure::Open => Severity::Medium,
                Exposure::Unknown => Severity::Low,
                Exposure::Tunnel | Exposure::Tls => Severity::Info,
            },
            Self::RequestWithoutMessageAuthenticator { exposure }
            | Self::ResponseWithoutMessageAuthenticator { exposure, .. }
            | Self::EapWithoutMessageAuthenticator { exposure, .. } => {
                if_exposed(*exposure, Severity::High)
            }
            Self::ResponseMessageAuthenticatorNotFirst { exposure, .. } => {
                if_exposed(*exposure, Severity::Medium)
            }
            Self::ProxyStateWithoutMessageAuthenticator { code, exposure } => match code {
                Code::AccessRequest => if_exposed(*exposure, Severity::High),
                _ => if_exposed(*exposure, Severity::Medium),
            },
            Self::WeakMethod { method, exposure } => match method {
                Method::MsChap => if_exposed(*exposure, Severity::High),
                _ => if_exposed(*exposure, Severity::Medium),
            },
            Self::MessageAuthenticatorRepeated { .. }
            | Self::MessageAuthenticatorLength { .. }
            | Self::StatusServerWithoutMessageAuthenticator
            | Self::KeyExposed { .. }
            | Self::Misplaced { .. } => Severity::Medium,
            Self::Malformed(_)
            | Self::Oversize { .. }
            | Self::CodeNotAssessed { .. }
            | Self::WrongDirection { .. }
            | Self::DynamicAuthorizationWithoutMessageAuthenticator { .. }
            | Self::DynamicAuthorizationWithoutTimestamp { .. }
            | Self::MixedMethods
            | Self::IdentityVisible { .. }
            | Self::Repeated { .. }
            | Self::InvalidAttributes { .. } => Severity::Low,
            Self::TrailingBytes { .. }
            | Self::UnexpectedPort { .. }
            | Self::RequestMessageAuthenticatorNotFirst
            | Self::MessageAuthenticatorNotAllowed
            | Self::NoKnownMethod
            | Self::IdentifiersVisible(_)
            | Self::UnassignedAttributes { .. }
            | Self::VendorNotAssessed { .. } => Severity::Info,
        }
    }

    /// The documents behind the finding.
    #[must_use]
    pub const fn basis(&self) -> Basis {
        match self {
            Self::Malformed(_) => Basis::rfc("RFC 2865 sections 3 and 5"),
            Self::Oversize { .. } => Basis::rfc("RFC 2865 section 3"),
            Self::PlainTransport { exposure } => match exposure {
                Exposure::Open | Exposure::Unknown => Basis::draft("sections 3.1 and 3.2"),
                Exposure::Tunnel | Exposure::Tls => Basis::draft("section 3.1"),
            },
            Self::RequestWithoutMessageAuthenticator { .. } => {
                Basis::both("RFC 5080 section 2.2.2", "section 4.2")
            }
            Self::ResponseWithoutMessageAuthenticator { .. }
            | Self::ResponseMessageAuthenticatorNotFirst { .. } => Basis::draft("section 4.5"),
            Self::RequestMessageAuthenticatorNotFirst => Basis::draft("section 4.2"),
            Self::EapWithoutMessageAuthenticator { .. } => {
                Basis::rfc("RFC 3579 sections 3.2 and 3.3")
            }
            Self::MessageAuthenticatorRepeated { .. } => Basis::rfc("RFC 2869 section 5.19"),
            Self::MessageAuthenticatorLength { .. } => Basis::rfc("RFC 3579 section 3.2"),
            Self::MessageAuthenticatorNotAllowed => Basis::rfc("RFC 9765 section 5.2"),
            Self::ProxyStateWithoutMessageAuthenticator { code, .. } => match code {
                Code::AccessRequest => Basis::draft("section 4.4"),
                _ => Basis::OWN,
            },
            Self::StatusServerWithoutMessageAuthenticator => Basis::rfc("RFC 5997 section 3"),
            Self::DynamicAuthorizationWithoutTimestamp { .. } => {
                Basis::rfc("RFC 5176 section 6.3")
            }
            Self::WeakMethod { method, exposure } => match (method, exposure.is_exposed()) {
                (Method::MsChap, true) => Basis::draft("section 3.3"),
                (Method::Chap, true) => Basis::draft("section 7.4"),
                _ => Basis::OWN,
            },
            Self::MixedMethods => Basis::rfc("RFC 3579 section 3.3"),
            Self::Misplaced { item, code } => match (item, code) {
                (_, Code::StatusServer)
                    if !matches!(item, Item::TunnelPassword | Item::MppeKey) =>
                {
                    Basis::rfc("RFC 5997 section 3")
                }
                (Item::UserPassword, _) => Basis::both("RFC 2865 section 5.2", "section 5.3.1"),
                (Item::ChapPassword, _) => Basis::rfc("RFC 2865 section 5.3"),
                (Item::EapMessage, _) => Basis::rfc("RFC 3579 section 3.3"),
                (Item::TunnelPassword, _) => Basis::both("RFC 2868 section 3.5", "section 5.3.2"),
                (Item::MppeKey, _) => Basis::both("RFC 2548 section 2.4", "section 5.3.2"),
                _ => Basis::OWN,
            },
            Self::IdentityVisible { .. } | Self::IdentifiersVisible(_) => {
                Basis::draft("section 7.9")
            }
            // The table for the packet type: Access-*, accounting, CoA.
            Self::Repeated { .. } => Basis::rfc(
                "RFC 2865 section 5.44, RFC 2866 section 5.13 or RFC 5176 section 3.6",
            ),
            // Section 5.3 of RFC 2869 is Event-Timestamp.
            Self::InvalidAttributes { .. } => Basis::rfc(
                "RFC 2865 section 5, RFC 2869 section 5.3 or RFC 6929 section 2",
            ),
            Self::TrailingBytes { .. }
            | Self::CodeNotAssessed { .. }
            | Self::WrongDirection { .. }
            | Self::UnexpectedPort { .. }
            | Self::DynamicAuthorizationWithoutMessageAuthenticator { .. }
            | Self::NoKnownMethod
            | Self::KeyExposed { .. }
            | Self::UnassignedAttributes { .. }
            | Self::VendorNotAssessed { .. } => Basis::OWN,
        }
    }
}

/// Writes ", first N" if there is one.
fn write_first(f: &mut fmt::Formatter<'_>, first: Option<impl fmt::Display>) -> fmt::Result {
    match first {
        Some(first) => write!(f, ", first {first}"),
        None => Ok(()),
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(error) => write!(f, "not a readable RADIUS packet: {error}"),
            Self::TrailingBytes { count } => write!(f, "{count} bytes after the packet"),
            Self::Oversize { length } => {
                write!(f, "packet length {length} is above 4096")
            }
            Self::CodeNotAssessed { code } => {
                write!(f, "packet type {code} is not assessed")
            }
            Self::WrongDirection { code } => {
                write!(f, "{code} travels in the wrong direction")
            }
            Self::UnexpectedPort { code, port } => {
                write!(f, "{code} does not belong to port {port}")
            }
            Self::PlainTransport { exposure } => f.write_str(match exposure {
                Exposure::Open => "RADIUS without TLS or DTLS, and nothing else protects it",
                Exposure::Unknown => "RADIUS, as far as known without TLS, DTLS or a tunnel",
                Exposure::Tunnel | Exposure::Tls => {
                    "RADIUS without TLS or DTLS inside a protected tunnel"
                }
            }),
            Self::RequestWithoutMessageAuthenticator { .. } => {
                f.write_str("Access-Request without Message-Authenticator (CVE-2024-3596)")
            }
            Self::ResponseWithoutMessageAuthenticator { code, .. } => {
                write!(f, "{code} without Message-Authenticator (CVE-2024-3596)")
            }
            Self::ResponseMessageAuthenticatorNotFirst { code, .. } => write!(
                f,
                "{code}: Message-Authenticator is not the first attribute (CVE-2024-3596)"
            ),
            Self::RequestMessageAuthenticatorNotFirst => {
                f.write_str("Access-Request: Message-Authenticator is not the first attribute")
            }
            Self::EapWithoutMessageAuthenticator { code, .. } => {
                write!(f, "{code} with EAP-Message but without Message-Authenticator")
            }
            Self::MessageAuthenticatorRepeated { count } => {
                write!(f, "{count} Message-Authenticator attributes instead of one")
            }
            Self::MessageAuthenticatorLength { count } => {
                write!(f, "Message-Authenticator with a wrong length, {count} in total")
            }
            Self::MessageAuthenticatorNotAllowed => {
                f.write_str("Message-Authenticator in RADIUS/1.1, where it is not allowed")
            }
            Self::ProxyStateWithoutMessageAuthenticator { code, .. } => {
                write!(f, "{code} with Proxy-State but without Message-Authenticator")
            }
            Self::StatusServerWithoutMessageAuthenticator => {
                f.write_str("Status-Server without Message-Authenticator")
            }
            Self::DynamicAuthorizationWithoutMessageAuthenticator { code } => {
                write!(f, "{code} without Message-Authenticator")
            }
            Self::DynamicAuthorizationWithoutTimestamp { code } => {
                write!(f, "{code} without Event-Timestamp can be replayed")
            }
            Self::WeakMethod { method, .. } => f.write_str(match method {
                Method::UserPassword => "User-Password is used",
                Method::Chap => "CHAP is used",
                Method::Arap => "ARAP is used",
                Method::Digest => "Digest authentication is used",
                Method::MsChap => "MS-CHAP is used, which is as weak as a readable password",
            }),
            Self::MixedMethods => {
                f.write_str("Access-Request with more than one authentication method")
            }
            Self::NoKnownMethod => {
                f.write_str("Access-Request without a known authentication method")
            }
            Self::KeyExposed { item } => {
                write!(f, "{item} on a transport that is not known to be protected")
            }
            Self::Misplaced { item, code } => write!(f, "{item} does not belong in {code}"),
            Self::IdentityVisible { identity } => f.write_str(match identity {
                Identity::NotAnonymised => "the login name is readable",
                _ => "a readable User-Name is not known to be anonymised",
            }),
            Self::IdentifiersVisible(found) => {
                f.write_str("readable identifiers of:")?;
                for (present, name) in [
                    (found.user, " user"),
                    (found.device, " device"),
                    (found.equipment, " equipment"),
                    (found.address, " address"),
                    (found.location, " location"),
                ] {
                    if present {
                        f.write_str(name)?;
                    }
                }
                Ok(())
            }
            Self::Repeated { item, count } => write!(f, "{item} occurs {count} times"),
            Self::InvalidAttributes { count, first } => {
                write!(f, "{count} attributes with a wrong format")?;
                write_first(f, *first)
            }
            Self::UnassignedAttributes { count, first } => {
                write!(f, "{count} attributes of unassigned types")?;
                write_first(f, *first)
            }
            Self::VendorNotAssessed {
                count,
                first_vendor,
            } => {
                write!(f, "{count} vendor attributes not assessed")?;
                write_first(f, *first_vendor)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn severity_drops_behind_a_protection() {
        let finding = |exposure| Finding::RequestWithoutMessageAuthenticator { exposure };
        assert_eq!(finding(Exposure::Open).severity(), Severity::High);
        assert_eq!(finding(Exposure::Unknown).severity(), Severity::High);
        assert_eq!(finding(Exposure::Tunnel).severity(), Severity::Low);
    }

    #[test]
    fn severities_are_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
    }

    #[test]
    fn basis_tells_rfc_from_draft_from_own() {
        let request = Finding::RequestWithoutMessageAuthenticator {
            exposure: Exposure::Open,
        };
        assert_eq!(request.basis().rfc, Some("RFC 5080 section 2.2.2"));
        assert_eq!(request.basis().draft, Some("section 4.2"));

        let response = Finding::ResponseWithoutMessageAuthenticator {
            code: Code::AccessAccept,
            exposure: Exposure::Open,
        };
        assert_eq!(response.basis().rfc, None);
        assert_eq!(response.basis().draft, Some("section 4.5"));

        let key = Finding::KeyExposed {
            item: Item::MppeKey,
        };
        assert!(key.basis().is_own_judgement());
    }

    #[test]
    fn misplaced_attributes_cite_the_rule_for_the_packet_type() {
        let basis = |item, code| Finding::Misplaced { item, code }.basis().rfc;
        assert_eq!(
            basis(Item::UserPassword, Code::StatusServer),
            Some("RFC 5997 section 3")
        );
        assert_eq!(
            basis(Item::UserPassword, Code::AccessAccept),
            Some("RFC 2865 section 5.2")
        );
        // The table in section 5.44 does not cover accounting, section 5.3 does.
        assert_eq!(
            basis(Item::ChapPassword, Code::AccountingRequest),
            Some("RFC 2865 section 5.3")
        );
        assert_eq!(
            basis(Item::MppeKey, Code::StatusServer),
            Some("RFC 2548 section 2.4")
        );
    }

    #[test]
    fn texts() {
        let identifiers = Identifiers {
            device: true,
            location: true,
            ..Identifiers::default()
        };
        assert_eq!(
            Finding::IdentifiersVisible(identifiers).to_string(),
            "readable identifiers of: device location"
        );
        assert_eq!(
            Finding::UnassignedAttributes {
                count: 2,
                first: Some(AttributeId::new(241, Some(200))),
            }
            .to_string(),
            "2 attributes of unassigned types, first 241.200"
        );
        assert_eq!(
            Finding::Malformed(Error::TooShort { available: 3 }).to_string(),
            "not a readable RADIUS packet: 3 bytes are too few for a RADIUS header"
        );
    }
}
