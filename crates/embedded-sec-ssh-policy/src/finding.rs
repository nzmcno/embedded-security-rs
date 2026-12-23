//! Typed findings with stable codes.

use core::fmt;

use crate::{Category, KexMarker, Printable, Rating};

/// Severity of a finding, from least to most severe.
///
/// Findings rate what is *offered*. An offered weak algorithm is used only if
/// the peer agrees to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Severity {
    /// Worth knowing, not a defect.
    Info,
    /// Discouraged, unusual or impossible to judge.
    Low,
    /// Gives an attacker or an outdated peer a weak option.
    Medium,
    /// No protection, or nothing better than weak algorithms on offer.
    High,
}

/// The direction of the connection a list applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the client to the server.
    ClientToServer,
    /// From the server to the client.
    ServerToClient,
    /// The same in both directions, or a list that has no direction.
    Both,
}

/// An algorithm name in one of the lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Offer<'a> {
    /// The kind of list.
    pub category: Category,
    /// The direction the list applies to.
    pub direction: Direction,
    /// The name as sent.
    pub name: &'a str,
}

impl<'a> Offer<'a> {
    pub(crate) const fn new(category: Category, direction: Direction, name: &'a str) -> Self {
        Self {
            category,
            direction,
            name,
        }
    }
}

/// One observation about an identification string or a KEXINIT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Finding<'a> {
    /// The peer speaks SSH-1 only.
    Ssh1Only,
    /// The peer speaks SSH-2 and still accepts SSH-1 (`1.99`).
    Ssh1Compatible,
    /// The protocol version is none of `2.0`, `1.99` and `1.x`.
    UnknownProtocolVersion(Printable<'a>),
    /// The identification string violates RFC 4253 section 4.2.
    NonConformingIdentification,

    /// The policy prohibits this name.
    Prohibited(Offer<'a>),
    /// The name is rated [`Rating::Weak`].
    Weak {
        /// The offered algorithm.
        offer: Offer<'a>,
        /// Source of the rating.
        reference: &'static str,
    },
    /// The name is rated [`Rating::Legacy`].
    Legacy {
        /// The offered algorithm.
        offer: Offer<'a>,
        /// Source of the rating.
        reference: &'static str,
    },
    /// This crate does not know the name. It may be weak.
    UnknownAlgorithm(Offer<'a>),
    /// No name in the list is rated [`Rating::Acceptable`].
    NoneAcceptable {
        /// The kind of list.
        category: Category,
        /// The direction the list applies to.
        direction: Direction,
        /// The best rating in the list.
        best: Rating,
    },
    /// The list names no algorithm, which RFC 4253 section 7.1 forbids.
    EmptyList {
        /// The kind of list.
        category: Category,
        /// The direction the list applies to.
        direction: Direction,
    },

    /// A host key algorithm that signs SHA-1 hashes. Reported instead of
    /// [`Finding::Weak`].
    Sha1HostKeySignature {
        /// The offered algorithm.
        name: &'a str,
        /// Source of the rating.
        reference: &'static str,
    },
    /// The cipher `none` is offered.
    NoEncryption(Direction),
    /// The MAC `none` is offered.
    NoIntegrity(Direction),
    /// The MAC tag is shorter than the policy asks for.
    ShortMacTag {
        /// The direction the list applies to.
        direction: Direction,
        /// The offered MAC.
        name: &'a str,
        /// Its tag length.
        tag_bits: u16,
    },
    /// A CBC cipher and an encrypt-and-MAC mode are offered together.
    CbcWithEncryptAndMac(Direction),
    /// A mode open to the Terrapin attack (CVE-2023-48795) is offered without
    /// the strict KEX marker.
    NoStrictKeyExchange,
    /// No known post-quantum key exchange method is offered.
    NoPostQuantumKeyExchange {
        /// The policy requires one.
        required: bool,
    },
    /// A marker that only the other role may send (RFC 8308 section 2.2).
    MarkerOfOtherRole(KexMarker),
    /// The reserved field is not zero (RFC 4253 section 7.1).
    ReservedFieldSet(u32),
}

impl Finding<'_> {
    /// Stable, machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Ssh1Only => "SSH-ID-V1",
            Self::Ssh1Compatible => "SSH-ID-V1-COMPAT",
            Self::UnknownProtocolVersion(_) => "SSH-ID-VERSION-UNKNOWN",
            Self::NonConformingIdentification => "SSH-ID-NONCONFORMING",
            Self::Prohibited(_) => "SSH-ALG-PROHIBITED",
            Self::Weak { .. } => "SSH-ALG-WEAK",
            Self::Legacy { .. } => "SSH-ALG-LEGACY",
            Self::UnknownAlgorithm(_) => "SSH-ALG-UNKNOWN",
            Self::NoneAcceptable { .. } => "SSH-ALG-NONE-ACCEPTABLE",
            Self::EmptyList { .. } => "SSH-LIST-EMPTY",
            Self::Sha1HostKeySignature { .. } => "SSH-HOSTKEY-SHA1",
            Self::NoEncryption(_) => "SSH-CIPHER-NONE",
            Self::NoIntegrity(_) => "SSH-MAC-NONE",
            Self::ShortMacTag { .. } => "SSH-MAC-SHORT",
            Self::CbcWithEncryptAndMac(_) => "SSH-CBC-ENCRYPT-AND-MAC",
            Self::NoStrictKeyExchange => "SSH-NO-STRICT-KEX",
            Self::NoPostQuantumKeyExchange { .. } => "SSH-NO-PQ-KEX",
            Self::MarkerOfOtherRole(_) => "SSH-MARKER-ROLE",
            Self::ReservedFieldSet(_) => "SSH-RESERVED-SET",
        }
    }

    /// Severity of this finding.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::Ssh1Only
            | Self::Prohibited(_)
            | Self::NoEncryption(_)
            | Self::NoIntegrity(_)
            | Self::NoneAcceptable {
                best: Rating::Weak, ..
            } => Severity::High,
            Self::Ssh1Compatible
            | Self::Weak { .. }
            | Self::Sha1HostKeySignature { .. }
            | Self::CbcWithEncryptAndMac(_)
            | Self::NoStrictKeyExchange
            | Self::NoPostQuantumKeyExchange { required: true }
            | Self::NoneAcceptable {
                best: Rating::Legacy,
                ..
            } => Severity::Medium,
            Self::UnknownProtocolVersion(_)
            | Self::Legacy { .. }
            | Self::UnknownAlgorithm(_)
            | Self::NoneAcceptable { .. }
            | Self::EmptyList { .. }
            | Self::ShortMacTag { .. }
            | Self::MarkerOfOtherRole(_) => Severity::Low,
            Self::NonConformingIdentification
            | Self::NoPostQuantumKeyExchange { required: false }
            | Self::ReservedFieldSet(_) => Severity::Info,
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::KeyExchange => "key exchange method",
            Self::HostKey => "host key algorithm",
            Self::Encryption => "cipher",
            Self::Mac => "mac",
            Self::Compression => "compression",
        })
    }
}

impl fmt::Display for Direction {
    /// Written after a noun; empty for [`Direction::Both`].
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ClientToServer => " (client to server)",
            Self::ServerToClient => " (server to client)",
            Self::Both => "",
        })
    }
}

impl fmt::Display for Offer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}{}", self.category, self.name, self.direction)
    }
}

/// `CODE: text`. Safe to print: names are printable ASCII, other text is
/// escaped.
impl fmt::Display for Finding<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            Self::Ssh1Only => f.write_str("only ssh-1 is supported"),
            Self::Ssh1Compatible => f.write_str("ssh-1 is accepted next to ssh-2"),
            Self::UnknownProtocolVersion(text) => write!(f, "unknown protocol version {text:?}"),
            Self::NonConformingIdentification => {
                f.write_str("identification string violates rfc 4253 section 4.2")
            }
            Self::Prohibited(offer) => write!(f, "{offer} is offered but prohibited by policy"),
            Self::Weak { offer, reference } => {
                write!(f, "weak {offer} is offered [{reference}]")
            }
            Self::Legacy { offer, reference } => {
                write!(f, "legacy {offer} is offered [{reference}]")
            }
            Self::UnknownAlgorithm(offer) => write!(f, "{offer} is offered but not known here"),
            Self::NoneAcceptable {
                category,
                direction,
                best,
            } => {
                let best = match best {
                    Rating::Weak => "weak",
                    Rating::Legacy => "legacy",
                    Rating::Unknown => "unknown",
                    Rating::Acceptable => "acceptable",
                };
                write!(
                    f,
                    "no {category}{direction} rated acceptable is offered, the best is {best}"
                )
            }
            Self::EmptyList {
                category,
                direction,
            } => write!(f, "no {category}{direction} is offered"),
            Self::Sha1HostKeySignature { name, reference } => write!(
                f,
                "host key algorithm {name} with sha-1 signatures is offered [{reference}]"
            ),
            Self::NoEncryption(direction) => {
                write!(f, "unencrypted transport{direction} is offered")
            }
            Self::NoIntegrity(direction) => {
                write!(f, "transport without integrity protection{direction} is offered")
            }
            Self::ShortMacTag {
                direction,
                name,
                tag_bits,
            } => write!(f, "mac {name}{direction} with a {tag_bits}-bit tag is offered"),
            Self::CbcWithEncryptAndMac(direction) => write!(
                f,
                "cbc ciphers and encrypt-and-mac modes{direction} are offered together"
            ),
            Self::NoStrictKeyExchange => f.write_str(
                "modes affected by terrapin (cve-2023-48795) are offered without strict kex",
            ),
            Self::NoPostQuantumKeyExchange { .. } => {
                f.write_str("no known post-quantum key exchange method is offered")
            }
            Self::MarkerOfOtherRole(marker) => {
                write!(f, "marker {} belongs to the other role", marker.name())
            }
            Self::ReservedFieldSet(value) => write!(f, "reserved field is {value:#010x}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn display_says_offered_and_names_the_source() {
        let offer = Offer::new(Category::Encryption, Direction::ServerToClient, "arcfour");
        let finding = Finding::Weak {
            offer,
            reference: "RFC 8758",
        };
        assert_eq!(
            finding.to_string(),
            "SSH-ALG-WEAK: weak cipher arcfour (server to client) is offered [RFC 8758]"
        );
        assert_eq!(
            Finding::NoneAcceptable {
                category: Category::Mac,
                direction: Direction::Both,
                best: Rating::Legacy,
            }
            .to_string(),
            "SSH-ALG-NONE-ACCEPTABLE: no mac rated acceptable is offered, the best is legacy"
        );
        assert_eq!(
            Finding::ReservedFieldSet(1).to_string(),
            "SSH-RESERVED-SET: reserved field is 0x00000001"
        );
    }

    #[test]
    fn untrusted_version_text_is_escaped() {
        let finding = Finding::UnknownProtocolVersion(Printable::new(b"9\x1b"));
        assert_eq!(
            finding.to_string(),
            r#"SSH-ID-VERSION-UNKNOWN: unknown protocol version "9\x1b""#
        );
    }

    #[test]
    fn severity_of_a_list_without_acceptable_names() {
        let severity = |best| {
            Finding::NoneAcceptable {
                category: Category::KeyExchange,
                direction: Direction::Both,
                best,
            }
            .severity()
        };
        assert_eq!(severity(Rating::Weak), Severity::High);
        assert_eq!(severity(Rating::Legacy), Severity::Medium);
        assert_eq!(severity(Rating::Unknown), Severity::Low);
        assert!(Severity::Info < Severity::Low && Severity::Medium < Severity::High);
    }
}
