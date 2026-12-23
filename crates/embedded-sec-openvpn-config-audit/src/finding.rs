//! Results of an audit.

use core::fmt;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A little weaker than necessary, or a layer is missing; check that it is
    /// intended.
    Low,
    /// Clearly weaker than necessary, or not effective as written.
    Medium,
    /// Protection that the owner relies on is missing, or a part of the input was not
    /// evaluated.
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        })
    }
}

/// Defines [`FindingKind`] with the code and the message of each kind.
macro_rules! kinds {
    ($($(#[doc = $doc:literal])+ $name:ident = $code:literal, $text:literal;)+) => {
        /// What was found. No variant carries text from the input.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum FindingKind {
            $($(#[doc = $doc])+ $name,)+
        }

        impl FindingKind {
            /// Stable code, for example `OVPN-NO-ENCRYPTION`.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$name => $code,)+
                }
            }

            const fn text(self) -> &'static str {
                match self {
                    $(Self::$name => $text,)+
                }
            }

            #[cfg(test)]
            const ALL: &'static [Self] = &[$(Self::$name),+];
        }
    };
}

kinds! {
    // Reading of the file.
    /// The text is UTF-16. Nothing was evaluated.
    Utf16 = "OVPN-UTF16", "UTF-16 text; nothing was evaluated";
    /// The line has a control character, an invisible one, or one that changes the
    /// text direction, and may look different from what OpenVPN reads. After a NUL byte
    /// OpenVPN ignores the rest of the line.
    MisleadingCharacter = "OVPN-MISLEADING-CHAR", "control, invisible or text direction character";
    /// An open quotation mark, a wrong backslash, or a line of more than 255 bytes.
    /// OpenVPN does not start.
    LineBroken = "OVPN-LINE-BROKEN", "quotation mark, backslash or length; OpenVPN cannot read the line";
    /// The end of a block is missing. The rest of the text belongs to it and was not
    /// evaluated. OpenVPN does not start.
    BlockOpen = "OVPN-BLOCK-OPEN", "block without an end; the rest was not evaluated";
    /// No version from 2.4 to 2.7 has the option. OpenVPN does not start, or skips the
    /// line if the text allows that. Neighbouring lines are one finding.
    OptionUnknown = "OVPN-OPTION-UNKNOWN", "unknown option; not in effect";
    /// The given version does not have the option, or no longer accepts it.
    OptionVersion = "OVPN-OPTION-VERSION", "this OpenVPN version does not accept the option";
    /// The number of parameters, a value or the place is wrong. OpenVPN does not start,
    /// or skips the line after `setenv opt`. Also `peer-fingerprint` without any
    /// fingerprint, which OpenVPN accepts and does not use.
    OptionRefused = "OVPN-OPTION-REFUSED", "wrong value, number of parameters or place; not in effect";
    /// The line has to do with security, and the crate does not judge it, or not
    /// completely.
    NotJudged = "OVPN-NOT-JUDGED", "this line can affect security and is not judged";
    /// Another file is read here. The crate does not see it.
    Include = "OVPN-INCLUDE", "another file is read here; not evaluated";
    /// Mistakes in option names do not stop OpenVPN. A protective option with a typing
    /// error is then silently missing.
    IgnoresUnknown = "OVPN-IGNORES-UNKNOWN", "unknown options do not stop OpenVPN";
    /// A later line replaces this one.
    Replaced = "OVPN-REPLACED", "a later line replaces this one";
    /// The option does not fit the others, or one that it needs is missing. OpenVPN does
    /// not start.
    Conflict = "OVPN-CONFLICT", "does not fit the other options, or a needed one is missing";
    /// The text does not show whether this is a server or a client. Rules for one side
    /// were not used.
    RoleUnclear = "OVPN-ROLE-UNCLEAR", "server or client is unclear; rules for one side were not used";
    /// OpenVPN does one thing, such as making a key, and ends. There is no tunnel.
    EndsAtOnce = "OVPN-ENDS-AT-ONCE", "OpenVPN does this and ends";
    /// Clients do not accept this option from a server.
    PushRefused = "OVPN-PUSH-REFUSED", "clients do not accept this option from a server";

    // Data channel.
    /// Neither TLS nor a static key is configured. OpenVPN up to 2.6 sends everything
    /// in clear text, and 2.7 with `allow-deprecated-insecure-static-crypto` as well.
    NoProtection = "OVPN-NO-PROTECTION", "neither TLS nor a static key; clear text, or no start";
    /// Data without encryption is allowed.
    NoEncryption = "OVPN-NO-ENCRYPTION", "data without encryption is allowed";
    /// Packets have no authentication, unless the cipher brings its own.
    NoAuthentication = "OVPN-NO-AUTHENTICATION", "packets without authentication, unless the cipher has its own";
    /// A cipher with blocks of 64 bits, such as Blowfish or Triple DES.
    SmallBlocks = "OVPN-SMALL-BLOCKS", "cipher with 64-bit blocks";
    /// Without `cipher`, OpenVPN can use Blowfish.
    OldDefaultCipher = "OVPN-OLD-DEFAULT-CIPHER", "no cipher set; the default can be Blowfish";
    /// Packets are authenticated with an old digest.
    WeakDigest = "OVPN-WEAK-DIGEST", "old digest for packets";
    /// The peers do not negotiate the cipher.
    NegotiationOff = "OVPN-NEGOTIATION-OFF", "cipher negotiation is off";
    /// One key that never changes protects all data.
    StaticKey = "OVPN-STATIC-KEY", "static key; whoever gets it can read all recorded traffic";
    /// Protection against repeated packets, or the random start of each packet, is off.
    ProtectionOff = "OVPN-PROTECTION-OFF", "a protection of the data channel is switched off";
    /// Data is compressed before it is encrypted. The length then tells something about
    /// the content.
    Compression = "OVPN-COMPRESSION", "compression; packet lengths can reveal content";
    /// Defaults of an older version are in use.
    CompatMode = "OVPN-COMPAT-MODE", "old defaults are in use";

    // Control channel.
    /// TLS 1.0 or 1.1 is allowed, or is the newest allowed.
    OldTls = "OVPN-OLD-TLS", "TLS 1.0 or 1.1";
    /// Without `tls-version-min`, the TLS library decides.
    TlsDefault = "OVPN-TLS-DEFAULT", "no tls-version-min; the TLS library decides";
    /// Neither `tls-auth` nor `tls-crypt`. The TLS port answers everybody.
    NoControlKey = "OVPN-NO-CONTROL-KEY", "no tls-crypt or tls-auth; TLS answers everybody";
    /// `tls-auth` uses the same key in both directions.
    NoKeyDirection = "OVPN-NO-KEY-DIRECTION", "tls-auth with one key for both directions";
    /// The list allows TLS ciphers without encryption or authentication, or broken ones.
    WeakTlsCipher = "OVPN-WEAK-TLS-CIPHER", "the TLS cipher list allows weak ciphers";
    /// Certificates with broken algorithms are accepted.
    WeakCertificates = "OVPN-WEAK-CERTIFICATES", "certificates with weak algorithms are accepted";
    /// OpenSSL's legacy provider brings back old algorithms.
    LegacyProvider = "OVPN-LEGACY-PROVIDER", "old algorithms are loaded";
    /// The keys of a session are not renewed by time or by volume.
    NoRenewal = "OVPN-NO-KEY-RENEWAL", "keys are not renewed by time or by volume";

    // Identity.
    /// The client accepts every certificate of its CA as the server, also that of
    /// another client. The TLS library refuses only one that is limited to other uses.
    ServerNotVerified = "OVPN-SERVER-NOT-VERIFIED", "any certificate of the CA is accepted as the server";
    /// The checks of the server that this text has do not show that it is a server.
    ServerCheckUnclear = "OVPN-SERVER-CHECK-UNCLEAR", "the crate cannot tell whether this check proves the server";
    /// The peer is checked for the wrong side: a server asked for a client certificate,
    /// or the other way round.
    WrongPeerKind = "OVPN-WRONG-PEER-KIND", "asks the peer for the certificate of the own side";
    /// Every certificate name with this beginning is accepted.
    NamePrefix = "OVPN-NAME-PREFIX", "only the beginning of the name is checked";
    /// An outdated check of the peer.
    OldPeerCheck = "OVPN-OLD-PEER-CHECK", "outdated check of the peer";
    /// Clients do not need a certificate.
    ClientCertOptional = "OVPN-CLIENT-CERT-OPTIONAL", "clients do not need a certificate";
    /// Clients do not need a password.
    PasswordOptional = "OVPN-PASSWORD-OPTIONAL", "clients can connect without a password";
    /// The name of a client comes from its login, not from its certificate.
    NameFromLogin = "OVPN-NAME-FROM-LOGIN", "the client name comes from the login";
    /// Several clients can use one certificate at the same time.
    DuplicateCn = "OVPN-DUPLICATE-CN", "several clients can share one certificate";
    /// A lost client certificate cannot be blocked.
    NoCrl = "OVPN-NO-CRL", "no crl-verify; a lost certificate cannot be blocked";
    /// Login tokens never expire.
    TokenNoExpiry = "OVPN-TOKEN-NO-EXPIRY", "login tokens without a time limit";
    /// Passwords can reach programs through the environment.
    PasswordEnv = "OVPN-PASSWORD-ENV", "passwords can be passed in the environment";

    // Network.
    /// Clients reach each other without passing the firewall of the server.
    ClientToClient = "OVPN-CLIENT-TO-CLIENT", "clients reach each other past the firewall";
    /// Connections that are not OpenVPN are passed on to another service.
    PortShare = "OVPN-PORT-SHARE", "passes other connections on to another service";
    /// IPv4 goes through the tunnel, and nothing in the text does the same for IPv6.
    Ipv6Outside = "OVPN-IPV6-OUTSIDE", "redirects IPv4 only; IPv6 can go past the tunnel";
    /// `pull-filter` is no protection against a hostile server.
    PullFilter = "OVPN-PULL-FILTER", "pull-filter does not protect against a hostile server";
    /// The peer may change its address.
    Float = "OVPN-FLOAT", "the peer may change its address";
    /// The password for the proxy goes to it in clear text, or weakly protected.
    ProxyClearText = "OVPN-PROXY-CLEAR-TEXT", "the proxy password can be read on the way to the proxy";

    // Device.
    /// OpenVPN runs a program of the owner.
    ScriptRuns = "OVPN-SCRIPT", "runs a program";
    /// A program is configured, and `script-security` does not allow it.
    ScriptBlocked = "OVPN-SCRIPT-BLOCKED", "a program that script-security does not allow";
    /// Programs are allowed, and none is configured.
    ScriptsAllowed = "OVPN-SCRIPTS-ALLOWED", "programs are allowed, but none is configured";
    /// Another program or library is loaded or replaced.
    Code = "OVPN-CODE", "loads code or replaces a system program";
    /// The management interface is on the network without a password.
    ManagementOpen = "OVPN-MANAGEMENT-OPEN", "management interface on the network without a password";
    /// The management interface is on the network, in clear text.
    ManagementNetwork = "OVPN-MANAGEMENT-NETWORK", "management interface on the network, in clear text";
    /// Every local user can use the management interface.
    ManagementLocal = "OVPN-MANAGEMENT-LOCAL", "every local user can use the management interface";
    /// OpenVPN keeps the rights with which it was started.
    KeepsPrivileges = "OVPN-KEEPS-PRIVILEGES", "user or group missing or root; OpenVPN keeps its rights";
    /// `chroot` without `user` and `group`. Root can leave the directory.
    ChrootAlone = "OVPN-CHROOT-ALONE", "chroot without user and group";
    /// The user `nobody` belongs to other services as well.
    SharedAccount = "OVPN-SHARED-ACCOUNT", "the user nobody is shared with other services";
    /// After giving up rights, a restart of the tunnel can fail.
    NotPersistent = "OVPN-NOT-PERSISTENT", "persist-tun or persist-key missing; a restart can fail";
    /// A file is in a directory where every local user can write.
    TempPath = "OVPN-TMP-PATH", "file in a directory for everybody";
    /// The log contains the keys of the data channel.
    KeysInLog = "OVPN-KEYS-IN-LOG", "verb 7 or more writes keys into the log";
    /// A password is read from a file on the device.
    PasswordFile = "OVPN-PASSWORD-FILE", "password in a file";
    /// Passwords stay in memory.
    PasswordCached = "OVPN-PASSWORD-CACHED", "no auth-nocache; passwords stay in memory";

    // Secrets in the text.
    /// A private key without a password, or one that the crate cannot recognise.
    PrivateKeyInText = "OVPN-PRIVATE-KEY-IN-TEXT", "private key in the text, not known to be encrypted";
    /// A private key that is encrypted with a password.
    EncryptedKeyInText = "OVPN-ENCRYPTED-KEY-IN-TEXT", "encrypted private key in the text";
    /// A key that several devices share.
    SharedKeyInText = "OVPN-SHARED-KEY-IN-TEXT", "shared key in the text";
    /// A password or login token.
    PasswordInText = "OVPN-PASSWORD-IN-TEXT", "password or login token in the text";
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// One finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// The line, counted from 1. `None` if something is missing in the whole text.
    pub line: Option<u32>,
    /// Another line that belongs to it, for example the one that replaces this one.
    pub related: Option<u32>,
    /// Number of places, at least 1. `line` is the first.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, line: Option<u32>) -> Self {
        Self {
            severity,
            kind,
            line,
            related: None,
            count: 1,
        }
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] OVPN-CONFLICT: line 7: does not fit the other options, or a
    /// needed one is missing (see line 9)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(line) = self.line {
            write!(f, "line {line}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see line {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about single
/// lines come first, in reading order, then those about the whole text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Findings<const N: usize> {
    items: [Option<Finding>; N],
    len: usize,
    dropped: usize,
    highest: Option<Severity>,
}

impl<const N: usize> Findings<N> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; N],
            len: 0,
            dropped: 0,
            highest: None,
        }
    }

    pub(crate) fn push(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind. `None` if it is not stored but may be
    /// among the [`dropped`](Self::dropped) ones.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> Option<bool> {
        if self.iter().any(|finding| finding.kind == kind) {
            Some(true)
        } else if self.dropped > 0 {
            None
        } else {
            Some(false)
        }
    }

    /// Number of stored findings.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if nothing was found, stored or dropped.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }

    /// Number of findings that did not fit.
    #[must_use]
    pub const fn dropped(&self) -> usize {
        self.dropped
    }

    /// The highest severity, including dropped findings.
    #[must_use]
    pub const fn highest_severity(&self) -> Option<Severity> {
        self.highest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn codes_are_unique() {
        for (at, kind) in FindingKind::ALL.iter().enumerate() {
            let later = FindingKind::ALL.iter().skip(at + 1);
            assert!(kind.code().starts_with("OVPN-"), "{}", kind.code());
            assert_eq!(later.filter(|other| other.code() == kind.code()).count(), 0);
        }
    }

    #[test]
    fn messages() {
        let mut finding = Finding::new(Severity::Low, FindingKind::Replaced, Some(7));
        assert_eq!(
            finding.to_string(),
            "[low] OVPN-REPLACED: line 7: a later line replaces this one"
        );
        finding.related = Some(9);
        finding.count = 2;
        assert_eq!(
            finding.to_string(),
            "[low] OVPN-REPLACED: line 7: a later line replaces this one (see line 9) (2 places)"
        );
        assert_eq!(
            Finding::new(Severity::Low, FindingKind::NoCrl, None).to_string(),
            "[low] OVPN-NO-CRL: no crl-verify; a lost certificate cannot be blocked"
        );
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(Finding::new(Severity::High, FindingKind::Utf16, None));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(Finding::new(Severity::Info, FindingKind::Float, Some(1)));
        one.push(Finding::new(Severity::Low, FindingKind::NoCrl, None));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert_eq!(one.contains(FindingKind::Float), Some(true));
        assert_eq!(one.contains(FindingKind::NoCrl), None);
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
