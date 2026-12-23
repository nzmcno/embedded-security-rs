//! What public sources say about algorithm names.
//!
//! Every entry names its source. The rating rules are in `docs/design.md`.

use crate::Role;

/// Which kind of algorithm a name-list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Category {
    /// Key exchange methods.
    KeyExchange,
    /// Server host key algorithms.
    HostKey,
    /// Ciphers.
    Encryption,
    /// Message authentication codes.
    Mac,
    /// Compression.
    Compression,
}

/// What the cited sources say about an algorithm, from worst to best.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Rating {
    /// Prohibited or discouraged by an RFC, or below a stated minimum strength.
    Weak,
    /// Not prohibited, but discouraged or no longer enabled by default.
    Legacy,
    /// The name is not in this crate's tables. It may be weak.
    Unknown,
    /// Nothing known against it. Not a recommendation.
    Acceptable,
}

/// Looks up the rating of a name. A marker in the key exchange list (see
/// [`KexMarker`]) is not an algorithm and yields [`Rating::Unknown`].
#[must_use]
pub fn rate(category: Category, name: &str) -> Rating {
    let known = match category {
        Category::KeyExchange => match classify_key_exchange(name) {
            Some(KeyExchangeName::Method(info)) => Some(info.rating),
            _ => None,
        },
        Category::HostKey => classify_host_key(name).map(|info| info.rating),
        Category::Encryption => classify_cipher(name).map(|info| info.rating),
        Category::Mac => classify_mac(name).map(|info| info.rating),
        Category::Compression => classify_compression(name).map(|info| info.rating),
    };
    known.unwrap_or(Rating::Unknown)
}

fn lookup<T: Copy>(table: &[(&str, T)], name: &str) -> Option<T> {
    table
        .iter()
        .find(|(known, _)| *known == name)
        .map(|&(_, info)| info)
}

// ---------------------------------------------------------------------------
// Key exchange
// ---------------------------------------------------------------------------

/// What a key exchange method needs from the server host key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostKeyNeed {
    /// A key that can sign.
    Signature,
    /// An elliptic curve key (`ecmqv-sha2`, RFC 5656 section 5).
    EcdsaKey,
    /// Nothing: GSS-API authenticates the server (RFC 4462 section 2).
    Nothing,
}

/// Properties of a key exchange method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct KeyExchangeInfo {
    /// Rating of the method.
    pub rating: Rating,
    /// Includes a key encapsulation mechanism designed to resist quantum
    /// computers.
    pub post_quantum: bool,
    /// What the method needs from the host key algorithm.
    pub host_key: HostKeyNeed,
    /// Source of the rating.
    pub reference: &'static str,
}

/// Names in the key exchange list that signal an extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KexMarker {
    /// `ext-info-c` or `ext-info-s`, by role (RFC 8308 section 2.1).
    ExtInfo(Role),
    /// `kex-strict-c` or `kex-strict-s` (draft-ietf-sshm-strict-kex-03).
    StrictKex(Role),
    /// `kex-strict-c-v00@openssh.com` or `kex-strict-s-v00@openssh.com`, the
    /// widely deployed form of the above.
    StrictKexV00(Role),
    /// `kexguess2@matt.ucc.asn.au` (Dropbear), sent by both roles.
    KexGuess2,
}

impl KexMarker {
    /// The role that sends this marker, if only one does.
    #[must_use]
    pub const fn role(self) -> Option<Role> {
        match self {
            Self::ExtInfo(role) | Self::StrictKex(role) | Self::StrictKexV00(role) => Some(role),
            Self::KexGuess2 => None,
        }
    }

    /// The marker as sent.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ExtInfo(Role::Client) => "ext-info-c",
            Self::ExtInfo(Role::Server) => "ext-info-s",
            Self::StrictKex(Role::Client) => "kex-strict-c",
            Self::StrictKex(Role::Server) => "kex-strict-s",
            Self::StrictKexV00(Role::Client) => "kex-strict-c-v00@openssh.com",
            Self::StrictKexV00(Role::Server) => "kex-strict-s-v00@openssh.com",
            Self::KexGuess2 => "kexguess2@matt.ucc.asn.au",
        }
    }
}

const MARKERS: [KexMarker; 7] = [
    KexMarker::ExtInfo(Role::Client),
    KexMarker::ExtInfo(Role::Server),
    KexMarker::StrictKex(Role::Client),
    KexMarker::StrictKex(Role::Server),
    KexMarker::StrictKexV00(Role::Client),
    KexMarker::StrictKexV00(Role::Server),
    KexMarker::KexGuess2,
];

/// A known name in the key exchange list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyExchangeName {
    /// A key exchange method.
    Method(KeyExchangeInfo),
    /// An extension marker, not a method.
    Marker(KexMarker),
}

const fn kex(rating: Rating, reference: &'static str) -> KeyExchangeInfo {
    KeyExchangeInfo {
        rating,
        post_quantum: false,
        host_key: HostKeyNeed::Signature,
        reference,
    }
}

const fn pq(rating: Rating, reference: &'static str) -> KeyExchangeInfo {
    KeyExchangeInfo {
        post_quantum: true,
        ..kex(rating, reference)
    }
}

const fn gss(rating: Rating, reference: &'static str) -> KeyExchangeInfo {
    KeyExchangeInfo {
        host_key: HostKeyNeed::Nothing,
        ..kex(rating, reference)
    }
}

const RFC_9142: &str = "RFC 9142 section 4";
const MLKEM: &str = "draft-harrison-mlkem-ssh-01";

static KEX_METHODS: &[(&str, KeyExchangeInfo)] = &[
    ("mlkem768x25519-sha256", pq(Rating::Acceptable, "RFC 10042")),
    ("mlkem768nistp256-sha256", pq(Rating::Acceptable, "RFC 10042")),
    ("mlkem1024nistp384-sha384", pq(Rating::Acceptable, "RFC 10042")),
    ("sntrup761x25519-sha512", pq(Rating::Acceptable, "RFC 9941")),
    (
        "sntrup761x25519-sha512@openssh.com",
        pq(Rating::Acceptable, "RFC 9941 section 3"),
    ),
    (
        "sntrup4591761x25519-sha512@tinyssh.org",
        pq(Rating::Legacy, "OpenSSH 8.5 release notes"),
    ),
    ("mlkem512-sha256", pq(Rating::Acceptable, MLKEM)),
    ("mlkem768-sha256", pq(Rating::Acceptable, MLKEM)),
    ("mlkem1024-sha384", pq(Rating::Acceptable, MLKEM)),
    ("curve25519-sha256", kex(Rating::Acceptable, RFC_9142)),
    (
        "curve25519-sha256@libssh.org",
        kex(Rating::Acceptable, "RFC 8731 section 1"),
    ),
    ("curve448-sha512", kex(Rating::Acceptable, RFC_9142)),
    ("diffie-hellman-group14-sha256", kex(Rating::Acceptable, RFC_9142)),
    ("diffie-hellman-group15-sha512", kex(Rating::Acceptable, RFC_9142)),
    ("diffie-hellman-group16-sha512", kex(Rating::Acceptable, RFC_9142)),
    ("diffie-hellman-group17-sha512", kex(Rating::Acceptable, RFC_9142)),
    ("diffie-hellman-group18-sha512", kex(Rating::Acceptable, RFC_9142)),
    (
        "diffie-hellman-group-exchange-sha256",
        kex(Rating::Acceptable, RFC_9142),
    ),
    ("rsa2048-sha256", kex(Rating::Acceptable, RFC_9142)),
    (
        "ecmqv-sha2",
        KeyExchangeInfo {
            host_key: HostKeyNeed::EcdsaKey,
            ..kex(Rating::Acceptable, RFC_9142)
        },
    ),
    (
        "diffie-hellman-group14-sha1",
        kex(Rating::Legacy, "RFC 9142 section 3; OpenSSH 8.2 release notes"),
    ),
    ("diffie-hellman-group1-sha1", kex(Rating::Weak, RFC_9142)),
    ("diffie-hellman-group-exchange-sha1", kex(Rating::Weak, RFC_9142)),
    ("rsa1024-sha1", kex(Rating::Weak, RFC_9142)),
];

/// GSS-API method families. An encoded mechanism identifier follows the prefix
/// (RFC 4462 section 2). Names with an `@` do not belong to them (IANA SSH
/// parameters, note on key exchange method names).
static GSS_FAMILIES: &[(&str, KeyExchangeInfo)] = &[
    ("gss-group1-sha1-", gss(Rating::Weak, RFC_9142)),
    ("gss-group14-sha1-", gss(Rating::Weak, RFC_9142)),
    ("gss-gex-sha1-", gss(Rating::Weak, RFC_9142)),
    ("gss-group14-sha256-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-group15-sha512-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-group16-sha512-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-group17-sha512-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-group18-sha512-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-nistp256-sha256-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-nistp384-sha384-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-nistp521-sha512-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-curve25519-sha256-", gss(Rating::Acceptable, RFC_9142)),
    ("gss-curve448-sha512-", gss(Rating::Acceptable, RFC_9142)),
];

/// Rates the curve part of `ecdh-sha2-*`, `ecdsa-sha2-*` and
/// `x509v3-ecdsa-sha2-*`: the curves of RFC 5656 section 10. Curves of less than
/// 224 bits give less than 112 bits of security (section 1), the minimum of
/// RFC 9142 section 3.
fn rate_curve(curve: &str) -> Option<Rating> {
    match curve {
        "nistp256" | "nistp384" | "nistp521" => Some(Rating::Acceptable),
        // nistp224, nistk233, nistb233, nistk283, nistk409, nistb409, nistt571
        "1.3.132.0.33" | "1.3.132.0.26" | "1.3.132.0.27" | "1.3.132.0.16" | "1.3.132.0.36"
        | "1.3.132.0.37" | "1.3.132.0.38" => Some(Rating::Acceptable),
        // nistk163, nistp192
        "1.3.132.0.1" | "1.2.840.10045.3.1.1" => Some(Rating::Weak),
        _ => None,
    }
}

const CURVES: &str = "RFC 5656 section 10; RFC 9142 section 3";

/// Classifies a name of the key exchange list. `None` means unknown, not fine.
#[must_use]
pub fn classify_key_exchange(name: &str) -> Option<KeyExchangeName> {
    if let Some(marker) = MARKERS.into_iter().find(|marker| marker.name() == name) {
        return Some(KeyExchangeName::Marker(marker));
    }
    let ecdh = || {
        let rating = rate_curve(name.strip_prefix("ecdh-sha2-")?)?;
        Some(kex(rating, CURVES))
    };
    let gss_family = || {
        if name.contains('@') {
            return None;
        }
        GSS_FAMILIES
            .iter()
            .find(|(prefix, _)| name.len() > prefix.len() && name.starts_with(prefix))
            .map(|&(_, info)| info)
    };
    lookup(KEX_METHODS, name)
        .or_else(ecdh)
        .or_else(gss_family)
        .map(KeyExchangeName::Method)
}

// ---------------------------------------------------------------------------
// Host keys
// ---------------------------------------------------------------------------

/// What a host key algorithm can do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostKeyKind {
    /// Signs.
    Signature,
    /// Signs with an ECDSA key, which `ecmqv-sha2` can use as well.
    Ecdsa,
    /// `null`: there is no host key (RFC 4462 section 5).
    Null,
}

impl HostKeyKind {
    /// Whether this kind of key gives a key exchange method what it needs.
    #[must_use]
    pub const fn satisfies(self, need: HostKeyNeed) -> bool {
        match need {
            HostKeyNeed::Signature => matches!(self, Self::Signature | Self::Ecdsa),
            HostKeyNeed::EcdsaKey => matches!(self, Self::Ecdsa),
            HostKeyNeed::Nothing => true,
        }
    }
}

/// Properties of a host key algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct HostKeyInfo {
    /// Rating of the algorithm. Says nothing about the size of an RSA key.
    pub rating: Rating,
    /// What the key can do.
    pub kind: HostKeyKind,
    /// The server signs a SHA-1 hash.
    pub sha1_signature: bool,
    /// Source of the rating.
    pub reference: &'static str,
}

const fn signs(reference: &'static str) -> HostKeyInfo {
    HostKeyInfo {
        rating: Rating::Acceptable,
        kind: HostKeyKind::Signature,
        sha1_signature: false,
        reference,
    }
}

const fn ecdsa(rating: Rating, reference: &'static str) -> HostKeyInfo {
    HostKeyInfo {
        rating,
        kind: HostKeyKind::Ecdsa,
        ..signs(reference)
    }
}

const fn sha1(reference: &'static str) -> HostKeyInfo {
    HostKeyInfo {
        rating: Rating::Weak,
        sha1_signature: true,
        ..signs(reference)
    }
}

const RSA_SHA1: &str = "RFC 8332 sections 1 and 5.2; OpenSSH 8.8 release notes";
const DSA: &str = "RFC 8332 section 1; OpenSSH 7.0 release notes";
const CERT: &str = "draft-miller-ssh-cert-06";
const CERT_V00: &str = "RFC 8332 section 1; OpenSSH 7.0 release notes";
const U2F: &str = "OpenSSH PROTOCOL.u2f";
const MLDSA: &str = "draft-sfluhrer-ssh-mldsa-08";
const COMPOSITE: &str = "draft-ietf-sshm-composite-sigs-00";
const COMPOSITE_CERT: &str = "OpenSSH myproposal.h (2026-12-22)";

static HOST_KEYS: &[(&str, HostKeyInfo)] = &[
    ("ssh-ed25519", signs("RFC 8709")),
    ("ssh-ed448", signs("RFC 8709")),
    ("rsa-sha2-256", signs("RFC 8332")),
    ("rsa-sha2-512", signs("RFC 8332")),
    ("ssh-rsa", sha1(RSA_SHA1)),
    ("ssh-dss", sha1(DSA)),
    // Certificates, by standard and by vendor name.
    ("ssh-ed25519-cert", signs(CERT)),
    ("ssh-ed25519-cert-v01@openssh.com", signs(CERT)),
    ("ssh-ed448-cert", signs(CERT)),
    ("rsa-sha2-256-cert", signs(CERT)),
    ("rsa-sha2-256-cert-v01@openssh.com", signs(CERT)),
    ("rsa-sha2-512-cert", signs(CERT)),
    ("rsa-sha2-512-cert-v01@openssh.com", signs(CERT)),
    ("ecdsa-sha2-nistp256-cert", ecdsa(Rating::Acceptable, CERT)),
    (
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        ecdsa(Rating::Acceptable, CERT),
    ),
    ("ecdsa-sha2-nistp384-cert", ecdsa(Rating::Acceptable, CERT)),
    (
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        ecdsa(Rating::Acceptable, CERT),
    ),
    ("ecdsa-sha2-nistp521-cert", ecdsa(Rating::Acceptable, CERT)),
    (
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        ecdsa(Rating::Acceptable, CERT),
    ),
    ("ssh-rsa-cert", sha1(RSA_SHA1)),
    ("ssh-rsa-cert-v01@openssh.com", sha1(RSA_SHA1)),
    ("ssh-dss-cert", sha1(DSA)),
    ("ssh-dss-cert-v01@openssh.com", sha1(DSA)),
    // Offered by default up to OpenSSH 6.9.
    ("ssh-rsa-cert-v00@openssh.com", sha1(CERT_V00)),
    ("ssh-dss-cert-v00@openssh.com", sha1(CERT_V00)),
    // Keys in security keys. They sign, but offer no key agreement.
    ("sk-ssh-ed25519@openssh.com", signs(U2F)),
    ("sk-ssh-ed25519-cert-v01@openssh.com", signs(U2F)),
    ("sk-ecdsa-sha2-nistp256@openssh.com", signs(U2F)),
    ("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", signs(U2F)),
    ("sk-ecdsa-sha2-nistp384@openssh.com", signs(U2F)),
    ("sk-ecdsa-sha2-nistp384-cert-v01@openssh.com", signs(U2F)),
    ("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", signs(U2F)),
    (
        "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
        signs(U2F),
    ),
    ("webauthn-sk-ecdsa-sha2-nistp384@openssh.com", signs(U2F)),
    (
        "webauthn-sk-ecdsa-sha2-nistp384-cert-v01@openssh.com",
        signs(U2F),
    ),
    // X.509 certificates. The ECDSA family is handled in `classify_host_key`.
    ("x509v3-rsa2048-sha256", signs("RFC 6187 section 3.3")),
    ("x509v3-ssh-rsa", sha1("RFC 6187 section 3.2; RFC 8332 section 1")),
    ("x509v3-ssh-dss", sha1("RFC 6187 section 3.1; RFC 8332 section 1")),
    // Post-quantum signatures.
    ("ssh-mldsa-44", signs(MLDSA)),
    ("ssh-mldsa-65", signs(MLDSA)),
    ("ssh-mldsa-87", signs(MLDSA)),
    ("ssh-mldsa44-ed25519", signs(COMPOSITE)),
    ("ssh-mldsa44-ed25519-cert", signs(COMPOSITE_CERT)),
    ("ssh-mldsa87-p384", signs(COMPOSITE)),
    ("ssh-mldsa87-p384-cert", signs(COMPOSITE_CERT)),
    (
        "null",
        HostKeyInfo {
            kind: HostKeyKind::Null,
            ..signs("RFC 4462 section 5")
        },
    ),
];

/// Classifies a host key algorithm. `None` means unknown, not fine.
#[must_use]
pub fn classify_host_key(name: &str) -> Option<HostKeyInfo> {
    lookup(HOST_KEYS, name).or_else(|| {
        let curve = name
            .strip_prefix("x509v3-")
            .unwrap_or(name)
            .strip_prefix("ecdsa-sha2-")?;
        Some(ecdsa(rate_curve(curve)?, CURVES))
    })
}

// ---------------------------------------------------------------------------
// Ciphers
// ---------------------------------------------------------------------------

/// How a cipher works, as far as it matters for combining it with a MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CipherMode {
    /// No encryption.
    None,
    /// Block cipher in CBC mode.
    Cbc,
    /// Block cipher in counter mode.
    Ctr,
    /// The RC4 stream cipher.
    Rc4,
    /// AES-GCM that skips MAC negotiation (draft-miller-sshm-aes-gcm-01).
    Gcm,
    /// AES-GCM whose name must be chosen as cipher and as MAC (RFC 5647
    /// section 5.1).
    GcmRfc5647,
    /// ChaCha20-Poly1305. Skips MAC negotiation.
    ChaCha20Poly1305,
}

impl CipherMode {
    /// Whether the MAC lists are ignored once this cipher is chosen.
    #[must_use]
    pub const fn ignores_mac_lists(self) -> bool {
        matches!(self, Self::Gcm | Self::ChaCha20Poly1305)
    }

    /// Whether packets are protected by a MAC algorithm of its own.
    #[must_use]
    pub const fn needs_separate_mac(self) -> bool {
        matches!(self, Self::None | Self::Cbc | Self::Ctr | Self::Rc4)
    }

    /// Whether the Terrapin attack (CVE-2023-48795) can delete packets with
    /// this cipher and MAC if strict KEX is not in use: ChaCha20-Poly1305
    /// always, CBC with an encrypt-then-MAC mode (draft-ietf-sshm-strict-kex-03
    /// section 2.2). `mac` is `None` if there is no separate MAC.
    #[must_use]
    pub fn is_terrapin_affected(self, mac: Option<MacMode>) -> bool {
        match self {
            Self::ChaCha20Poly1305 => true,
            Self::Cbc => mac == Some(MacMode::EncryptThenMac),
            _ => false,
        }
    }
}

/// Properties of a cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CipherInfo {
    /// Rating of the cipher.
    pub rating: Rating,
    /// Mode of operation.
    pub mode: CipherMode,
    /// Source of the rating.
    pub reference: &'static str,
}

const fn cipher(rating: Rating, mode: CipherMode, reference: &'static str) -> CipherInfo {
    CipherInfo {
        rating,
        mode,
        reference,
    }
}

const fn ctr() -> CipherInfo {
    cipher(Rating::Acceptable, CipherMode::Ctr, "RFC 4344 section 4")
}

/// CBC with a 128-bit block.
const fn cbc() -> CipherInfo {
    cipher(
        Rating::Legacy,
        CipherMode::Cbc,
        "RFC 4344 section 6.2; OpenSSH 6.7 and 7.6 release notes",
    )
}

/// A 64-bit block, in any mode.
const fn small_block(mode: CipherMode) -> CipherInfo {
    cipher(
        Rating::Weak,
        mode,
        "OpenSSH 7.4 release notes (64-bit block ciphers)",
    )
}

const fn rc4() -> CipherInfo {
    cipher(Rating::Weak, CipherMode::Rc4, "RFC 8758")
}

const fn gcm() -> CipherInfo {
    cipher(
        Rating::Acceptable,
        CipherMode::Gcm,
        "draft-miller-sshm-aes-gcm-01",
    )
}

const fn chacha() -> CipherInfo {
    cipher(
        Rating::Acceptable,
        CipherMode::ChaCha20Poly1305,
        "draft-ietf-sshm-chacha20-poly1305-04",
    )
}

static CIPHERS: &[(&str, CipherInfo)] = &[
    ("chacha20-poly1305@openssh.com", chacha()),
    ("chacha20-poly1305", chacha()),
    ("aes128-gcm@openssh.com", gcm()),
    ("aes256-gcm@openssh.com", gcm()),
    ("aes128-gcm", gcm()),
    ("aes256-gcm", gcm()),
    (
        "AEAD_AES_128_GCM",
        cipher(Rating::Acceptable, CipherMode::GcmRfc5647, "RFC 5647"),
    ),
    (
        "AEAD_AES_256_GCM",
        cipher(Rating::Acceptable, CipherMode::GcmRfc5647, "RFC 5647"),
    ),
    ("aes128-ctr", ctr()),
    ("aes192-ctr", ctr()),
    ("aes256-ctr", ctr()),
    ("twofish128-ctr", ctr()),
    ("twofish192-ctr", ctr()),
    ("twofish256-ctr", ctr()),
    ("serpent128-ctr", ctr()),
    ("serpent192-ctr", ctr()),
    ("serpent256-ctr", ctr()),
    ("aes128-cbc", cbc()),
    ("aes192-cbc", cbc()),
    ("aes256-cbc", cbc()),
    ("rijndael-cbc@lysator.liu.se", cbc()),
    ("twofish-cbc", cbc()),
    ("twofish128-cbc", cbc()),
    ("twofish192-cbc", cbc()),
    ("twofish256-cbc", cbc()),
    ("serpent128-cbc", cbc()),
    ("serpent192-cbc", cbc()),
    ("serpent256-cbc", cbc()),
    ("3des-cbc", small_block(CipherMode::Cbc)),
    ("blowfish-cbc", small_block(CipherMode::Cbc)),
    ("cast128-cbc", small_block(CipherMode::Cbc)),
    ("idea-cbc", small_block(CipherMode::Cbc)),
    ("3des-ctr", small_block(CipherMode::Ctr)),
    ("blowfish-ctr", small_block(CipherMode::Ctr)),
    ("cast128-ctr", small_block(CipherMode::Ctr)),
    ("idea-ctr", small_block(CipherMode::Ctr)),
    (
        "des-cbc",
        cipher(
            Rating::Weak,
            CipherMode::Cbc,
            "IANA SSH parameters: HISTORIC",
        ),
    ),
    ("arcfour", rc4()),
    ("arcfour128", rc4()),
    ("arcfour256", rc4()),
    (
        "none",
        cipher(Rating::Weak, CipherMode::None, "RFC 4253 section 6.3"),
    ),
];

/// Classifies a cipher. `None` means unknown, not fine.
#[must_use]
pub fn classify_cipher(name: &str) -> Option<CipherInfo> {
    lookup(CIPHERS, name)
}

// ---------------------------------------------------------------------------
// MACs
// ---------------------------------------------------------------------------

/// How a MAC is combined with the cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MacMode {
    /// No integrity protection.
    None,
    /// MAC over the plaintext, sent next to the ciphertext (RFC 4253
    /// section 6.4).
    EncryptAndMac,
    /// MAC over the ciphertext (`*-etm@openssh.com`).
    EncryptThenMac,
    /// Placeholder name of an AEAD cipher (RFC 5647).
    Aead,
}

/// Properties of a MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MacInfo {
    /// Rating of the algorithm, apart from the length of its tag.
    pub rating: Rating,
    /// How it is combined with the cipher.
    pub mode: MacMode,
    /// Length of the tag in bits. 0 for `none`.
    pub tag_bits: u16,
    /// Source of the rating.
    pub reference: &'static str,
}

const fn mac(rating: Rating, tag_bits: u16, reference: &'static str) -> MacInfo {
    MacInfo {
        rating,
        mode: MacMode::EncryptAndMac,
        tag_bits,
        reference,
    }
}

const fn etm(info: MacInfo) -> MacInfo {
    MacInfo {
        mode: MacMode::EncryptThenMac,
        ..info
    }
}

const HMAC_SHA2_256: MacInfo = mac(Rating::Acceptable, 256, "RFC 6668");
const HMAC_SHA2_512: MacInfo = mac(Rating::Acceptable, 512, "RFC 6668");
const UMAC_64: MacInfo = mac(Rating::Acceptable, 64, "OpenSSH PROTOCOL section 1.1");
const UMAC_128: MacInfo = mac(Rating::Acceptable, 128, "OpenSSH 6.2 release notes");
/// RFC 6194 sees no indication that the attacks on SHA-1 extend to HMAC.
const HMAC_SHA1: MacInfo = mac(Rating::Acceptable, 160, "RFC 6194 section 3.3");
const HMAC_SHA1_96: MacInfo = mac(Rating::Legacy, 96, "OpenSSH 7.2 release notes");
const HMAC_MD5: MacInfo = mac(
    Rating::Legacy,
    128,
    "RFC 6151 section 2; OpenSSH 7.2 release notes",
);
const HMAC_MD5_96: MacInfo = MacInfo {
    tag_bits: 96,
    ..HMAC_MD5
};
const HMAC_RIPEMD160: MacInfo = mac(Rating::Legacy, 160, "OpenSSH 7.6 release notes");
const HMAC_SHA2_96: MacInfo = mac(Rating::Legacy, 96, "OpenSSH 6.1 release notes");
const AEAD: MacInfo = MacInfo {
    mode: MacMode::Aead,
    ..mac(Rating::Acceptable, 128, "RFC 5647")
};

static MACS: &[(&str, MacInfo)] = &[
    ("hmac-sha2-256", HMAC_SHA2_256),
    ("hmac-sha2-256-etm@openssh.com", etm(HMAC_SHA2_256)),
    ("hmac-sha2-512", HMAC_SHA2_512),
    ("hmac-sha2-512-etm@openssh.com", etm(HMAC_SHA2_512)),
    ("umac-128@openssh.com", UMAC_128),
    ("umac-128-etm@openssh.com", etm(UMAC_128)),
    ("umac-64@openssh.com", UMAC_64),
    ("umac-64-etm@openssh.com", etm(UMAC_64)),
    ("hmac-sha1", HMAC_SHA1),
    ("hmac-sha1-etm@openssh.com", etm(HMAC_SHA1)),
    ("hmac-sha1-96", HMAC_SHA1_96),
    ("hmac-sha1-96-etm@openssh.com", etm(HMAC_SHA1_96)),
    ("hmac-md5", HMAC_MD5),
    ("hmac-md5-etm@openssh.com", etm(HMAC_MD5)),
    ("hmac-md5-96", HMAC_MD5_96),
    ("hmac-md5-96-etm@openssh.com", etm(HMAC_MD5_96)),
    ("hmac-ripemd160", HMAC_RIPEMD160),
    ("hmac-ripemd160@openssh.com", HMAC_RIPEMD160),
    ("hmac-ripemd160-etm@openssh.com", etm(HMAC_RIPEMD160)),
    ("hmac-sha2-256-96", HMAC_SHA2_96),
    ("hmac-sha2-512-96", HMAC_SHA2_96),
    ("AEAD_AES_128_GCM", AEAD),
    ("AEAD_AES_256_GCM", AEAD),
    (
        "none",
        MacInfo {
            mode: MacMode::None,
            ..mac(Rating::Weak, 0, "RFC 4253 section 6.4")
        },
    ),
];

/// Classifies a MAC. `None` means unknown, not fine.
#[must_use]
pub fn classify_mac(name: &str) -> Option<MacInfo> {
    lookup(MACS, name)
}

// ---------------------------------------------------------------------------
// Compression
// ---------------------------------------------------------------------------

/// Properties of a compression algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct CompressionInfo {
    /// Rating of the algorithm.
    pub rating: Rating,
    /// Source of the rating.
    pub reference: &'static str,
}

static COMPRESSIONS: &[(&str, CompressionInfo)] = &[
    (
        "none",
        CompressionInfo {
            rating: Rating::Acceptable,
            reference: "RFC 4253 section 6.2",
        },
    ),
    // Starts after user authentication.
    (
        "zlib@openssh.com",
        CompressionInfo {
            rating: Rating::Acceptable,
            reference: "OpenSSH PROTOCOL section 1.2",
        },
    ),
    // Runs before authentication, on data of anyone who can connect.
    (
        "zlib",
        CompressionInfo {
            rating: Rating::Legacy,
            reference: "OpenSSH 7.4 and 9.9 release notes",
        },
    ),
];

/// Classifies a compression algorithm. `None` means unknown, not fine.
#[must_use]
pub fn classify_compression(name: &str) -> Option<CompressionInfo> {
    lookup(COMPRESSIONS, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_NAME_LEN;

    fn check_table<T>(table: &[(&str, T)]) {
        for (index, (name, _)) in table.iter().enumerate() {
            assert!(!name.is_empty() && name.len() <= MAX_NAME_LEN, "{name}");
            assert!(name.bytes().all(|b| b.is_ascii_graphic() && b != b','), "{name}");
            assert!(
                table[..index].iter().all(|(earlier, _)| earlier != name),
                "{name} is listed twice"
            );
        }
    }

    #[test]
    fn tables_hold_valid_unique_names() {
        check_table(KEX_METHODS);
        check_table(GSS_FAMILIES);
        check_table(HOST_KEYS);
        check_table(CIPHERS);
        check_table(MACS);
        check_table(COMPRESSIONS);
        for marker in MARKERS {
            assert_eq!(lookup(KEX_METHODS, marker.name()), None);
        }
    }

    #[test]
    fn names_and_modes_agree() {
        for (name, info) in MACS {
            assert_eq!(
                name.ends_with("-etm@openssh.com"),
                info.mode == MacMode::EncryptThenMac,
                "{name}"
            );
        }
        for (name, info) in CIPHERS {
            assert_eq!(name.contains("-cbc"), info.mode == CipherMode::Cbc, "{name}");
            assert_eq!(name.contains("-ctr"), info.mode == CipherMode::Ctr, "{name}");
        }
        for (name, info) in HOST_KEYS {
            // Every algorithm that signs with SHA-1 is weak and vice versa.
            assert_eq!(info.sha1_signature, info.rating == Rating::Weak, "{name}");
        }
        for (name, info) in KEX_METHODS {
            assert_eq!(
                info.post_quantum,
                name.contains("mlkem") || name.contains("sntrup"),
                "{name}"
            );
        }
    }

    #[test]
    fn rating_order_is_worst_to_best() {
        assert!(Rating::Weak < Rating::Legacy);
        assert!(Rating::Legacy < Rating::Unknown);
        assert!(Rating::Unknown < Rating::Acceptable);
    }
}
