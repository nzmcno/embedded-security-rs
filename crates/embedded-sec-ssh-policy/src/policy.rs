//! Assessment of one side's offer.

use crate::{
    classify_cipher, classify_compression, classify_host_key, classify_key_exchange, classify_mac,
    Category, CipherMode, Direction, Directional, Finding, Identification, KexInit, KexMarker,
    KeyExchangeName, MacMode, NameList, Offer, ProtocolVersion, Rating, Role,
};

/// What the operator wants to be told, on top of the built-in ratings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SshPolicy<'p> {
    /// Shorter MAC tags are reported. Default 128, which reports `umac-64` and
    /// the 96-bit variants.
    pub min_mac_tag_bits: u16,
    /// Names reported with high severity in any list, whatever their rating.
    /// `none` therefore also matches the usual absence of compression; cipher
    /// and MAC `none` have findings of their own.
    pub prohibited: &'p [&'p str],
    /// Names this crate does not know but the operator has checked. They count
    /// as acceptable. Has no effect on names with a rating.
    pub reviewed: &'p [&'p str],
    /// Raises a missing post-quantum key exchange from information to a
    /// medium finding.
    pub require_post_quantum: bool,
}

impl SshPolicy<'_> {
    /// The defaults: tags of 128 bits, empty lists, post-quantum key exchange
    /// not required.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            min_mac_tag_bits: 128,
            prohibited: &[],
            reviewed: &[],
            require_post_quantum: false,
        }
    }
}

impl Default for SshPolicy<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// Reports SSH-1 support and format violations of an identification string.
///
/// The software name is not judged; it is whatever the peer claims.
pub fn assess_identification<'a>(
    identification: &Identification<'a>,
    mut sink: impl FnMut(Finding<'a>),
) {
    match identification.protocol_version() {
        ProtocolVersion::V2 => {}
        ProtocolVersion::V2WithV1 => sink(Finding::Ssh1Compatible),
        ProtocolVersion::V1 => sink(Finding::Ssh1Only),
        ProtocolVersion::Unknown => sink(Finding::UnknownProtocolVersion(
            identification.protocol_text(),
        )),
    }
    if !identification.is_conforming() {
        sink(Finding::NonConformingIdentification);
    }
}

/// Reports what `sender` offers in its first KEXINIT of a connection.
///
/// All findings are about the offer. Which algorithms are used depends on the
/// other side; see [`negotiate`](crate::negotiate). Repeated names are reported
/// once, and so are lists that are equal in both directions. MAC names are
/// rated only if a cipher offered for the same direction may need them. The
/// order of findings is not specified.
///
/// Strict KEX markers may be missing in later KEXINITs of a connection, so
/// [`Finding::NoStrictKeyExchange`] is meaningful for the first one only.
pub fn assess_offer<'a>(
    offer: &KexInit<'a>,
    sender: Role,
    policy: &SshPolicy<'_>,
    mut sink: impl FnMut(Finding<'a>),
) {
    let mut lists = ListAssessment {
        policy,
        sink: &mut sink,
    };
    lists.assess(Category::KeyExchange, Direction::Both, offer.key_exchange, true);
    lists.assess(Category::HostKey, Direction::Both, offer.host_key, true);
    lists.assess_directions(
        Category::Encryption,
        offer.encryption.map(|ciphers| (ciphers, true)),
    );
    lists.assess_directions(
        Category::Mac,
        offer
            .encryption
            .zip(offer.mac)
            .map(|(ciphers, macs)| (macs, may_need_mac(ciphers))),
    );
    lists.assess_directions(
        Category::Compression,
        offer.compression.map(|algorithms| (algorithms, true)),
    );

    assess_modes(offer, sender, &mut sink);
    assess_key_exchange(offer, sender, policy, &mut sink);
    if offer.reserved != 0 {
        sink(Finding::ReservedFieldSet(offer.reserved));
    }
}

/// `false` if every offered cipher is a known one that brings its own
/// integrity protection.
fn may_need_mac(ciphers: NameList<'_>) -> bool {
    ciphers.is_empty()
        || ciphers
            .iter()
            .any(|name| classify_cipher(name).map_or(true, |info| info.mode.needs_separate_mac()))
}

struct ListAssessment<'s, F> {
    policy: &'s SshPolicy<'s>,
    sink: &'s mut F,
}

impl<'a, F: FnMut(Finding<'a>)> ListAssessment<'_, F> {
    /// Each list comes with whether its names are rated.
    fn assess_directions(&mut self, category: Category, lists: Directional<(NameList<'a>, bool)>) {
        let Directional {
            client_to_server,
            server_to_client,
        } = lists;
        if client_to_server == server_to_client {
            self.assess(category, Direction::Both, client_to_server.0, client_to_server.1);
        } else {
            for (direction, (list, rated)) in [
                (Direction::ClientToServer, client_to_server),
                (Direction::ServerToClient, server_to_client),
            ] {
                self.assess(category, direction, list, rated);
            }
        }
    }

    fn assess(
        &mut self,
        category: Category,
        direction: Direction,
        list: NameList<'a>,
        rated: bool,
    ) {
        let mut best: Option<Rating> = None;
        for name in list.distinct() {
            let offer = Offer::new(category, direction, name);
            if self.policy.prohibited.contains(&name) {
                (self.sink)(Finding::Prohibited(offer));
            }
            if rated {
                // `None` is below every rating.
                best = best.max(self.assess_name(offer));
            }
        }
        match best {
            Some(Rating::Acceptable) => {}
            Some(best) => (self.sink)(Finding::NoneAcceptable {
                category,
                direction,
                best,
            }),
            None if rated || list.is_empty() => (self.sink)(Finding::EmptyList {
                category,
                direction,
            }),
            None => {}
        }
    }

    /// Returns the rating, or `None` for a marker.
    fn assess_name(&mut self, offer: Offer<'a>) -> Option<Rating> {
        let Offer {
            direction, name, ..
        } = offer;
        // The finding that replaces `Finding::Weak`, if there is a better one.
        let mut specific = None;
        let known = match offer.category {
            Category::KeyExchange => match classify_key_exchange(name) {
                Some(KeyExchangeName::Marker(_)) => return None,
                Some(KeyExchangeName::Method(info)) => Some((info.rating, info.reference)),
                None => None,
            },
            Category::HostKey => classify_host_key(name).map(|info| {
                let reference = info.reference;
                if info.sha1_signature {
                    specific = Some(Finding::Sha1HostKeySignature { name, reference });
                }
                (info.rating, reference)
            }),
            Category::Encryption => classify_cipher(name).map(|info| {
                if info.mode == CipherMode::None {
                    specific = Some(Finding::NoEncryption(direction));
                }
                (info.rating, info.reference)
            }),
            Category::Mac => classify_mac(name).map(|info| {
                if info.mode == MacMode::None {
                    specific = Some(Finding::NoIntegrity(direction));
                } else if info.tag_bits < self.policy.min_mac_tag_bits {
                    (self.sink)(Finding::ShortMacTag {
                        direction,
                        name,
                        tag_bits: info.tag_bits,
                    });
                }
                (info.rating, info.reference)
            }),
            Category::Compression => {
                classify_compression(name).map(|info| (info.rating, info.reference))
            }
        };
        let (rating, reference) = match known {
            Some(known) => known,
            None if self.policy.reviewed.contains(&name) => (Rating::Acceptable, ""),
            None => (Rating::Unknown, ""),
        };
        let finding = match rating {
            Rating::Weak => specific.or(Some(Finding::Weak { offer, reference })),
            Rating::Legacy => Some(Finding::Legacy { offer, reference }),
            Rating::Unknown => Some(Finding::UnknownAlgorithm(offer)),
            Rating::Acceptable => None,
        };
        if let Some(finding) = finding {
            (self.sink)(finding);
        }
        Some(rating)
    }
}

/// Combinations of cipher and MAC that matter together.
fn assess_modes<'a>(offer: &KexInit<'a>, sender: Role, sink: &mut impl FnMut(Finding<'a>)) {
    let pairs = offer.encryption.zip(offer.mac);
    let cbc_with_encrypt_and_mac = pairs.map(|(ciphers, macs)| {
        offers_mode(ciphers, CipherMode::Cbc) && offers_mac_mode(macs, MacMode::EncryptAndMac)
    });
    let direction = match (
        cbc_with_encrypt_and_mac.client_to_server,
        cbc_with_encrypt_and_mac.server_to_client,
    ) {
        (true, true) => Some(Direction::Both),
        (true, false) => Some(Direction::ClientToServer),
        (false, true) => Some(Direction::ServerToClient),
        (false, false) => None,
    };
    if let Some(direction) = direction {
        sink(Finding::CbcWithEncryptAndMac(direction));
    }

    let terrapin = pairs.map(|(ciphers, macs)| {
        let mac = offers_mac_mode(macs, MacMode::EncryptThenMac).then_some(MacMode::EncryptThenMac);
        ciphers
            .iter()
            .filter_map(classify_cipher)
            .any(|info| info.mode.is_terrapin_affected(mac))
    });
    let strict = [KexMarker::StrictKex(sender), KexMarker::StrictKexV00(sender)]
        .into_iter()
        .any(|marker| offer.key_exchange.contains(marker.name()));
    if (terrapin.client_to_server || terrapin.server_to_client) && !strict {
        sink(Finding::NoStrictKeyExchange);
    }
}

fn offers_mode(ciphers: NameList<'_>, mode: CipherMode) -> bool {
    ciphers
        .iter()
        .filter_map(classify_cipher)
        .any(|info| info.mode == mode)
}

fn offers_mac_mode(macs: NameList<'_>, mode: MacMode) -> bool {
    macs.iter()
        .filter_map(classify_mac)
        .any(|info| info.mode == mode)
}

/// Post-quantum methods and misplaced markers.
fn assess_key_exchange<'a>(
    offer: &KexInit<'a>,
    sender: Role,
    policy: &SshPolicy<'_>,
    sink: &mut impl FnMut(Finding<'a>),
) {
    let mut post_quantum = false;
    for name in offer.key_exchange.distinct() {
        match classify_key_exchange(name) {
            Some(KeyExchangeName::Method(info)) => post_quantum |= info.post_quantum,
            Some(KeyExchangeName::Marker(marker)) => {
                if marker.role().is_some_and(|role| role != sender) {
                    sink(Finding::MarkerOfOtherRole(marker));
                }
            }
            None => {}
        }
    }
    if !post_quantum {
        sink(Finding::NoPostQuantumKeyExchange {
            required: policy.require_post_quantum,
        });
    }
}
