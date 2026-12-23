//! What two offers lead to (RFC 4253 section 7.1).

use crate::{
    classify_cipher, classify_host_key, classify_key_exchange, classify_mac, CipherMode,
    Directional, HostKeyNeed, KexInit, KexMarker, KeyExchangeName, MacMode, NameList, Role,
};

/// The outcome for one list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Choice<'a> {
    /// Both sides use this algorithm.
    Algorithm(&'a str),
    /// The cipher brings its own integrity protection. The MAC lists are
    /// ignored, even if they have no name in common.
    ImplicitMac,
    /// There is no valid choice, and the parties must disconnect.
    Failed(FailureReason),
}

impl<'a> Choice<'a> {
    /// The name of the chosen algorithm.
    #[must_use]
    pub const fn algorithm(self) -> Option<&'a str> {
        match self {
            Self::Algorithm(name) => Some(name),
            Self::ImplicitMac | Self::Failed(_) => None,
        }
    }

    fn from_common_name(name: Option<&'a str>) -> Self {
        name.map_or(Self::Failed(FailureReason::NoCommonName), Self::Algorithm)
    }
}

/// Why there is no valid choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FailureReason {
    /// The lists have no name in common.
    NoCommonName,
    /// There are common names, but no common host key algorithm that the key
    /// exchange method can use.
    NoSuitableHostKey,
    /// The first match is an extension marker (RFC 8308 section 2.2).
    MarkerChosen(KexMarker),
    /// `AEAD_AES_*_GCM` was chosen as cipher or as MAC, but not as both
    /// (RFC 5647 section 5.1).
    AeadMismatch,
    /// The choice depends on another one that failed.
    DependsOnFailedChoice,
}

/// The algorithms two peers would choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Negotiation<'a> {
    /// Key exchange method.
    pub key_exchange: Choice<'a>,
    /// Server host key algorithm.
    pub host_key: Choice<'a>,
    /// Cipher per direction.
    pub encryption: Directional<Choice<'a>>,
    /// MAC per direction.
    pub mac: Directional<Choice<'a>>,
    /// Compression per direction.
    pub compression: Directional<Choice<'a>>,
    /// Both sides signal strict KEX by the same form of the marker
    /// (draft-ietf-sshm-strict-kex-03 section 3.1). Valid for the first
    /// KEXINIT of a connection only.
    pub strict_kex: bool,
    /// An unknown name influenced the result. Unknown methods and host key
    /// algorithms are taken to work with signatures, unknown ciphers to need a
    /// separate MAC. The real peers may choose differently.
    pub relies_on_unknown_names: bool,
}

impl Negotiation<'_> {
    /// Whether every list led to a valid choice.
    #[must_use]
    pub fn is_successful(&self) -> bool {
        [
            self.key_exchange,
            self.host_key,
            self.encryption.client_to_server,
            self.encryption.server_to_client,
            self.mac.client_to_server,
            self.mac.server_to_client,
            self.compression.client_to_server,
            self.compression.server_to_client,
        ]
        .iter()
        .all(|choice| !matches!(choice, Choice::Failed(_)))
    }

    /// Whether the chosen cipher and MAC of either direction are open to the
    /// Terrapin attack (CVE-2023-48795) because strict KEX is not active.
    ///
    /// `None` if the names do not tell: strict KEX is not active, no direction is
    /// known to be open, and in one of them no cipher was chosen, the cipher is
    /// unknown, or the cipher uses CBC and its MAC is unknown (it may be an
    /// encrypt-then-MAC mode) or was not chosen.
    #[must_use]
    pub fn is_terrapin_exposed(&self) -> Option<bool> {
        if self.strict_kex {
            return Some(false);
        }
        let affected = self.encryption.zip(self.mac).map(|(cipher, mac)| {
            let mode = classify_cipher(cipher.algorithm()?)?.mode;
            let mac_mode = mac
                .algorithm()
                .and_then(classify_mac)
                .map(|info| info.mode);
            if mode == CipherMode::Cbc && mac_mode.is_none() {
                return None;
            }
            Some(mode.is_terrapin_affected(mac_mode))
        });
        match (affected.client_to_server, affected.server_to_client) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        }
    }
}

/// Computes the algorithms that follow from both KEXINITs according to
/// RFC 4253 section 7.1.
///
/// - **Key exchange.** If both sides prefer the same method, it is chosen.
///   Otherwise the first method of the client that the server also offers and
///   for which both sides share a host key algorithm it can work with.
/// - **Host key.** The first algorithm of the client that the server also offers
///   and that the method can work with.
/// - **Everything else.** The first name of the client that the server also
///   offers. AES-GCM and ChaCha20-Poly1305 replace the MAC negotiation
///   (draft-miller-sshm-aes-gcm-01 section 2,
///   draft-ietf-sshm-chacha20-poly1305-04 section 5), except for the names of
///   RFC 5647, which must be chosen as cipher and as MAC.
///
/// Implementations may deviate:
///
/// - OpenSSH does not look at the host key lists when it chooses the method,
///   which makes a difference only if the first common method has no suitable
///   common host key algorithm.
/// - OpenSSH ignores all names after the 40th of a server list. Dropbear
///   refuses lists of more than 50 names.
/// - OpenSSH and Dropbear know only the `-v00@openssh.com` form of the strict
///   KEX markers.
///
/// "Prefer the same method" compares the key exchange lists only, as section
/// 7.1 words it. Section 7 calls a guess wrong if the preferred host key
/// algorithms differ, too. Language lists and `first_kex_packet_follows` are
/// not evaluated.
#[must_use]
pub fn negotiate<'a>(client: &KexInit<'a>, server: &KexInit<'a>) -> Negotiation<'a> {
    let mut relies_on_unknown_names = false;

    let host_keys = HostKeys {
        signature: HostKeyMatch::find(client, server, HostKeyNeed::Signature),
        ecdsa: HostKeyMatch::find(client, server, HostKeyNeed::EcdsaKey),
        any: HostKeyMatch::find(client, server, HostKeyNeed::Nothing),
    };
    let method = choose_key_exchange(client, server, &host_keys, &mut relies_on_unknown_names);
    let key_exchange = match method {
        Ok((name, _)) => Choice::Algorithm(name),
        Err(reason) => Choice::Failed(reason),
    };
    let host_key = match method {
        Ok((_, need)) => match host_keys.for_need(need).name {
            Some(name) => Choice::Algorithm(name),
            None if host_keys.any.name.is_some() => {
                Choice::Failed(FailureReason::NoSuitableHostKey)
            }
            None => Choice::Failed(FailureReason::NoCommonName),
        },
        Err(_) => Choice::Failed(FailureReason::DependsOnFailedChoice),
    };

    let encryption = client
        .encryption
        .zip(server.encryption)
        .map(|(client, server)| Choice::from_common_name(first_common(client, server)));
    let mac = encryption
        .zip(client.mac.zip(server.mac))
        .map(|(cipher, (client, server))| {
            choose_mac(cipher, client, server, &mut relies_on_unknown_names)
        });
    let compression = client
        .compression
        .zip(server.compression)
        .map(|(client, server)| Choice::from_common_name(first_common(client, server)));

    let both_send = |marker: fn(Role) -> KexMarker| {
        client.key_exchange.contains(marker(Role::Client).name())
            && server.key_exchange.contains(marker(Role::Server).name())
    };
    Negotiation {
        key_exchange,
        host_key,
        encryption,
        mac,
        compression,
        strict_kex: both_send(KexMarker::StrictKex) || both_send(KexMarker::StrictKexV00),
        relies_on_unknown_names,
    }
}

fn common_names<'a>(
    client: NameList<'a>,
    server: NameList<'a>,
) -> impl Iterator<Item = &'a str> + 'a {
    client.iter().filter(move |name| server.contains(name))
}

fn first_common<'a>(client: NameList<'a>, server: NameList<'a>) -> Option<&'a str> {
    common_names(client, server).next()
}

/// The first common host key algorithm that meets a need.
#[derive(Clone, Copy)]
struct HostKeyMatch<'a> {
    name: Option<&'a str>,
    /// An unknown name was chosen or passed over.
    assumed: bool,
}

impl<'a> HostKeyMatch<'a> {
    fn find(client: &KexInit<'a>, server: &KexInit<'a>, need: HostKeyNeed) -> Self {
        let mut assumed = false;
        let name = common_names(client.host_key, server.host_key).find(|name| {
            match classify_host_key(name) {
                Some(info) => info.kind.satisfies(need),
                None => {
                    assumed |= need != HostKeyNeed::Nothing;
                    need != HostKeyNeed::EcdsaKey
                }
            }
        });
        Self { name, assumed }
    }
}

/// Computed once, because every method of the client may ask.
struct HostKeys<'a> {
    signature: HostKeyMatch<'a>,
    ecdsa: HostKeyMatch<'a>,
    any: HostKeyMatch<'a>,
}

impl<'a> HostKeys<'a> {
    const fn for_need(&self, need: HostKeyNeed) -> HostKeyMatch<'a> {
        match need {
            HostKeyNeed::Signature => self.signature,
            HostKeyNeed::EcdsaKey => self.ecdsa,
            HostKeyNeed::Nothing => self.any,
        }
    }
}

fn choose_key_exchange<'a>(
    client: &KexInit<'a>,
    server: &KexInit<'a>,
    host_keys: &HostKeys<'a>,
    relies_on_unknown_names: &mut bool,
) -> Result<(&'a str, HostKeyNeed), FailureReason> {
    let preferred = client.key_exchange.first();
    let same_guess = preferred.is_some() && preferred == server.key_exchange.first();

    let mut failure = FailureReason::NoCommonName;
    for name in common_names(client.key_exchange, server.key_exchange) {
        let need = match classify_key_exchange(name) {
            Some(KeyExchangeName::Method(info)) => info.host_key,
            Some(KeyExchangeName::Marker(marker)) => {
                return Err(FailureReason::MarkerChosen(marker));
            }
            None => {
                *relies_on_unknown_names = true;
                HostKeyNeed::Signature
            }
        };
        let host_key = host_keys.for_need(need);
        *relies_on_unknown_names |= host_key.assumed;
        // With the same guess on both sides, this is the first iteration.
        if same_guess || need == HostKeyNeed::Nothing || host_key.name.is_some() {
            return Ok((name, need));
        }
        failure = FailureReason::NoSuitableHostKey;
    }
    Err(failure)
}

fn choose_mac<'a>(
    cipher: Choice<'a>,
    client: NameList<'a>,
    server: NameList<'a>,
    relies_on_unknown_names: &mut bool,
) -> Choice<'a> {
    let Some(cipher) = cipher.algorithm() else {
        return Choice::Failed(FailureReason::DependsOnFailedChoice);
    };
    let mode = classify_cipher(cipher).map(|info| info.mode);
    *relies_on_unknown_names |= mode.is_none();
    if mode.is_some_and(CipherMode::ignores_mac_lists) {
        return Choice::ImplicitMac;
    }
    let choice = Choice::from_common_name(first_common(client, server));
    let Some(mac) = choice.algorithm() else {
        return choice;
    };
    let is_aead_mac = classify_mac(mac).is_some_and(|info| info.mode == MacMode::Aead);
    if (mode == Some(CipherMode::GcmRfc5647) || is_aead_mac) && mac != cipher {
        return Choice::Failed(FailureReason::AeadMismatch);
    }
    choice
}
