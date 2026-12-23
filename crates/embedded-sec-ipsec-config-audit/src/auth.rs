//! Judges how the two sides prove who they are.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::text::{self, Peers};

/// Shortest RSA key, by RFC 8247.
const RSA_BITS: u32 = 2048;

/// Shortest elliptic curve. Smaller ones are below 128 bits of security.
const CURVE_BITS: u32 = 256;

/// Way to authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    /// Certificate or raw public key.
    Key,
    /// Pre-shared key.
    Shared,
    /// EAP with a password that the server's certificate has to protect.
    EapPassword,
    /// EAP with a method that somebody else chooses.
    EapOpen,
    /// EAP with a method that protects itself, such as TLS.
    Eap,
    Xauth,
    /// XAuth that accepts everything.
    XauthUnchecked,
    /// All of them.
    Any,
    /// No connection at all.
    Never,
}

/// What a value of `auth` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Auth {
    pub(crate) method: Method,
    /// Whether every word was known.
    pub(crate) is_clear: bool,
    pub(crate) has_weak_hash: bool,
    pub(crate) has_weak_size: bool,
}

impl Auth {
    pub(crate) const fn new(method: Method) -> Self {
        Self {
            method,
            is_clear: true,
            has_weak_hash: false,
            has_weak_size: false,
        }
    }
}

/// Reads a value such as `psk`, `eap-tls:ecdsa-384-sha384` or
/// `rsa-3072-sha256-ike:rsa/pss-sha256`.
pub(crate) fn parse(value: &[u8]) -> Auth {
    let mut parts = value.splitn(2, |byte| *byte == b':');
    let start = parts.next().unwrap_or(value);
    let constraints = parts.next();
    let method = match start {
        b"psk" => Method::Shared,
        b"any" => Method::Any,
        b"never" => Method::Never,
        b"xauth" => Method::Xauth,
        b"xauth-noauth" => Method::XauthUnchecked,
        b"eap" => Method::EapOpen,
        _ if start.starts_with(b"xauth-") => Method::Xauth,
        _ => {
            if let Some(name) = start.strip_prefix(b"eap-") {
                return parse_eap(name, constraints);
            }
            return parse_constraints(value, Method::Key);
        }
    };
    let mut auth = Auth::new(method);
    auth.is_clear = constraints.is_none();
    auth
}

fn parse_eap(name: &[u8], constraints: Option<&[u8]>) -> Auth {
    let mut is_known = true;
    // Numbers are those of IANA.
    let method = match name {
        b"md5" | b"mschapv2" | b"gtc" | b"4" | b"6" | b"26" => Method::EapPassword,
        b"dynamic" | b"radius" => Method::EapOpen,
        b"tls" | b"ttls" | b"peap" | b"sim" | b"aka" | b"tnc" | b"13" | b"18" | b"21" | b"23"
        | b"25" | b"50" => Method::Eap,
        _ => {
            is_known = matches!(name, [b'0'..=b'9', ..]);
            Method::EapOpen
        }
    };
    let mut auth = match constraints {
        Some(words) => parse_constraints(words, method),
        None => Auth::new(method),
    };
    auth.is_clear &= is_known;
    auth
}

/// Kind of key that a number after it is about.
enum KeyType {
    Rsa,
    Curve,
    Other,
}

/// Reads words such as `rsa-3072-ecdsa-384-sha384`. If the first one is no kind of
/// key, any method is assumed.
fn parse_constraints(words: &[u8], method: Method) -> Auth {
    let mut auth = Auth::new(method);
    let mut key = None;
    for word in words.split(|byte| *byte == b'-') {
        // What follows is only about IKE and not about the certificates. It may stand in
        // the middle.
        let word = word.strip_prefix(b"ike:").unwrap_or(word);
        match word {
            b"rsa" | b"rsa/pss" => key = Some(KeyType::Rsa),
            b"ecdsa" => key = Some(KeyType::Curve),
            b"pubkey" | b"ed25519" | b"ed448" | b"bliss" => key = Some(KeyType::Other),
            _ if text::strip_prefix_ignoring_case(word, b"mldsa").is_some() => {
                key = Some(KeyType::Other);
            }
            b"md5" | b"sha1" => auth.has_weak_hash = true,
            b"sha224" | b"sha256" | b"sha384" | b"sha512" | b"sha3_224" | b"sha3_256"
            | b"sha3_384" | b"sha3_512" | b"identity" => {}
            _ => match (text::decimal(word), &key) {
                (Some(bits), Some(KeyType::Rsa)) => auth.has_weak_size |= bits < RSA_BITS,
                (Some(bits), Some(KeyType::Curve)) => auth.has_weak_size |= bits < CURVE_BITS,
                (None, Some(KeyType::Curve)) if is_curve(word) => {
                    auth.has_weak_size |= has_small_size(word);
                }
                _ => auth.is_clear = false,
            },
        }
        if key.is_none() {
            // Not a kind of key, so that nothing is known about the method.
            auth.is_clear = false;
            if method == Method::Key {
                auth.method = Method::Any;
            }
        }
    }
    auth
}

/// Whether the word can be the name or the object identifier of a curve.
fn is_curve(word: &[u8]) -> bool {
    let is_name = [&b"p"[..], b"secp", b"prime", b"brainpool", b"nist"]
        .iter()
        .any(|prefix| {
            text::strip_prefix_ignoring_case(word, prefix)
                .is_some_and(|rest| !rest.is_empty() && rest.iter().all(u8::is_ascii_alphanumeric))
        });
    let is_identifier = word.contains(&b'.')
        && word
            .iter()
            .all(|byte| byte.is_ascii_digit() || *byte == b'.');
    is_name || is_identifier
}

/// Whether the name of a curve has a size below 256 bits.
fn has_small_size(word: &[u8]) -> bool {
    [b"160", b"192", b"224"]
        .iter()
        .any(|size| word.windows(3).any(|part| part == *size))
}

/// Rounds of authentication that are looked at, for each side.
const ROUNDS: usize = 4;

/// One round of authentication of one side.
#[derive(Clone, Copy)]
pub(crate) struct Round {
    pub(crate) method: Method,
    pub(crate) place: Place,
    pub(crate) option: &'static str,
    /// Whether every name is accepted.
    pub(crate) is_any_name: bool,
}

/// The rounds of one side.
#[derive(Clone, Copy)]
pub(crate) struct Rounds {
    items: [Option<Round>; ROUNDS],
    len: usize,
}

impl Rounds {
    pub(crate) const NONE: Self = Self {
        items: [None; ROUNDS],
        len: 0,
    };

    /// Adds a round, and reports it if there is no room.
    pub(crate) fn push(&mut self, round: Round, report: &mut dyn Report) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(round);
            self.len += 1;
        } else {
            report.add(Finding::new(Severity::High, FindingKind::TooLarge).at(round.place));
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Round> + '_ {
        self.items.iter().flatten()
    }

    pub(crate) fn has(&self, method: Method) -> bool {
        self.iter().any(|round| round.method == method)
    }

    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// What matters about a connection for IKE, in both formats.
pub(crate) struct Connection {
    /// Start of the section.
    pub(crate) place: Place,
    /// Whether IKEv1 is used or accepted, and where that is said.
    pub(crate) ikev1: Option<(Place, &'static str)>,
    /// Where aggressive mode is switched on.
    pub(crate) aggressive: Option<Place>,
    /// Where peers may come from.
    pub(crate) peers: Peers,
    pub(crate) local: Rounds,
    pub(crate) remote: Rounds,
}

impl Connection {
    /// Reports weaknesses in how the two sides authenticate.
    pub(crate) fn judge(&self, report: &mut dyn Report) {
        if let Some((place, option)) = self.ikev1 {
            report.add(
                Finding::new(Severity::Low, FindingKind::IkeV1)
                    .at(place)
                    .option(option),
            );
        }
        self.judge_aggressive_mode(report);
        if self.remote.is_empty() {
            // Not better than a certificate with any name.
            let severity = if self.peers.have_host {
                Severity::High
            } else {
                Severity::Medium
            };
            report.add(Finding::new(severity, FindingKind::PeerUndefined).at(self.place));
        }
        for round in self.remote.iter() {
            self.judge_peer(round, report);
        }
        for round in self.local.iter() {
            if matches!(round.method, Method::EapPassword | Method::EapOpen) {
                // The peer proves nothing before it gets an answer that depends on the
                // password.
                if !self.remote.has(Method::Key) {
                    let is_open = self.remote.is_empty() || self.remote.has(Method::Any);
                    let severity = if is_open { Severity::Medium } else { Severity::High };
                    add(severity, FindingKind::EapUnprotected, round, report);
                }
            }
        }
    }

    fn judge_aggressive_mode(&self, report: &mut dyn Report) {
        let Some(place) = self.aggressive else {
            return;
        };
        let has_shared = self.local.has(Method::Shared)
            || self.remote.has(Method::Shared)
            || self.remote.has(Method::Any)
            || self.remote.is_empty();
        let (severity, kind) = if self.ikev1.is_none() {
            (Severity::Low, FindingKind::WithoutEffect)
        } else if has_shared {
            (Severity::High, FindingKind::AggressivePsk)
        } else {
            (Severity::Low, FindingKind::AggressiveMode)
        };
        report.add(Finding::new(severity, kind).at(place).option("aggressive"));
    }

    fn judge_peer(&self, round: &Round, report: &mut dyn Report) {
        if round.method == Method::Any {
            add(Severity::Medium, FindingKind::PeerAnyMethod, round, report);
        }
        match round.method {
            Method::Key | Method::Any if round.is_any_name => {
                // A gateway for many devices has to accept many names. A device that
                // connects to one gateway must not take another device for it, also if it
                // lets in others next to that gateway.
                let severity = if self.peers.have_host {
                    Severity::High
                } else {
                    Severity::Low
                };
                add(severity, FindingKind::PeerAnyName, round, report);
            }
            Method::Shared if round.is_any_name && self.peers.are_many => {
                add(Severity::Medium, FindingKind::SharedByMany, round, report);
            }
            Method::EapPassword | Method::EapOpen => {
                if round.method == Method::EapPassword {
                    add(Severity::Low, FindingKind::EapPassword, round, report);
                }
                // Without a local section, a certificate is the default.
                if !self.local.is_empty() && !self.local.has(Method::Key) {
                    add(Severity::High, FindingKind::EapUnprotected, round, report);
                }
            }
            Method::Xauth => add(Severity::Low, FindingKind::Xauth, round, report),
            Method::XauthUnchecked => {
                add(Severity::Medium, FindingKind::XauthUnchecked, round, report);
            }
            _ => {}
        }
    }
}

fn add(severity: Severity, kind: FindingKind, round: &Round, report: &mut dyn Report) {
    report.add(
        Finding::new(severity, kind)
            .at(round.place)
            .option(round.option),
    );
}

/// Reports weak signatures and keys that a value allows, and words that are not known.
pub(crate) fn report_constraints(
    auth: Auth,
    place: Place,
    option: &'static str,
    report: &mut dyn Report,
) {
    for (is_there, kind) in [
        (!auth.is_clear, FindingKind::ValueMalformed),
        (auth.has_weak_hash, FindingKind::WeakSignature),
        (auth.has_weak_size, FindingKind::WeakKeySize),
    ] {
        if is_there {
            report.add(Finding::new(Severity::Medium, kind).at(place).option(option));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn methods() {
        for (text, method, is_clear) in [
            ("pubkey", Method::Key, true),
            ("rsa/pss-sha256", Method::Key, true),
            ("ike:pubkey-sha384-sha256", Method::Key, true),
            ("rsa-sha256-sha384-ike:rsa/pss-sha384", Method::Key, true),
            ("pubkey-ike:other", Method::Key, false),
            ("ike:", Method::Any, false),
            ("mldsa65-identity", Method::Key, true),
            ("MLDSA87_ED448-identity", Method::Key, true),
            ("psk", Method::Shared, true),
            ("any", Method::Any, true),
            ("never", Method::Never, true),
            ("xauth", Method::Xauth, true),
            ("xauth-pam", Method::Xauth, true),
            ("xauth-noauth", Method::XauthUnchecked, true),
            ("eap", Method::EapOpen, true),
            ("eap-radius", Method::EapOpen, true),
            ("eap-mschapv2", Method::EapPassword, true),
            ("eap-26", Method::EapPassword, true),
            ("eap-tls:ecdsa-384-sha384", Method::Eap, true),
            ("eap-7-12345", Method::EapOpen, true),
            ("eap-other", Method::EapOpen, false),
            ("PSK", Method::Any, false),
            ("psk:a", Method::Shared, false),
            ("sha256", Method::Any, false),
            ("pubkey-other", Method::Key, false),
            ("pubkey-256", Method::Key, false),
            ("other:rsa", Method::Any, false),
            ("", Method::Any, false),
        ] {
            let auth = parse(text.as_bytes());
            assert_eq!((auth.method, auth.is_clear), (method, is_clear), "{text}");
        }
    }

    #[test]
    fn constraints() {
        for (text, hash, size) in [
            ("pubkey-sha1-sha256", true, false),
            ("rsa-2048-sha256", false, false),
            ("rsa-1024-sha256", false, true),
            ("rsa-3072-ecdsa-224", false, true),
            ("ecdsa-p256-sha256", false, false),
            ("ecdsa-p192", false, true),
            ("ecdsa-brainpoolP384r1", false, false),
            ("ecdsa-1.3.36.3.3.2.8.1.1.11-sha384", false, false),
            ("ike:rsa-1024-md5", true, true),
            ("rsa-3072-sha256-ike:rsa-sha1", true, false),
            ("ecdsa-p384-sha384-ike:ecdsa-p192", false, true),
            ("eap-tls:rsa-1024", false, true),
        ] {
            let auth = parse(text.as_bytes());
            assert!(auth.is_clear, "{text}");
            assert_eq!((auth.has_weak_hash, auth.has_weak_size), (hash, size), "{text}");
        }
    }
}
