//! Results of an audit.

use core::fmt;

use crate::field::Field;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A protection is missing or cannot be judged; check that it is intended.
    Low,
    /// A protection is weak, or the program refuses the line or reads it
    /// differently from what it suggests.
    Medium,
    /// Strangers can read the traffic, join, or pose as the network, or a part of
    /// the text was not judged.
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

/// Place in a configuration. Both numbers count from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Location {
    // 0 stands for "none".
    line: u32,
    network: u32,
}

impl Location {
    pub(crate) const fn new(line: u32, network: u32) -> Self {
        Self { line, network }
    }

    /// Line of the text. For a missing setting, the line where its network
    /// starts, or `None` if no line stands for that.
    #[must_use]
    pub const fn line(&self) -> Option<u32> {
        non_zero(self.line)
    }

    /// Number of the network: the BSS in `hostapd.conf`, where 1 is the one before
    /// the first `bss=`, or the `network` block in `wpa_supplicant.conf`. `None`
    /// for findings outside such a block.
    #[must_use]
    pub const fn network(&self) -> Option<u32> {
        non_zero(self.network)
    }
}

const fn non_zero(number: u32) -> Option<u32> {
    if number == 0 {
        None
    } else {
        Some(number)
    }
}

impl fmt::Display for Location {
    /// For example `line 7, network 2`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.line(), self.network()) {
            (Some(line), Some(network)) => write!(f, "line {line}, network {network}"),
            (Some(line), None) => write!(f, "line {line}"),
            (None, Some(network)) => write!(f, "network {network}"),
            (None, None) => f.write_str("configuration"),
        }
    }
}

/// What was found. No variant carries text from the configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text is UTF-16. Nothing was judged.
    Utf16,
    /// The text starts with a UTF-8 byte order mark, which becomes a part of the
    /// first line. It was skipped here.
    ByteOrderMark,
    /// A line has a control character other than a tab, also in a comment. The
    /// line may look different from what is read.
    ControlCharacter,
    /// A line of `hostapd.conf` ends with a carriage return, as in files from
    /// Windows. hostapd takes it as a part of the value; it was removed here.
    /// Reported once.
    CarriageReturn,
    /// The line is longer than the buffer of the program. hostapd reads the rest
    /// as another line, wpa_supplicant ignores it.
    LineTooLong,
    /// The line has no `=`, or is a comment that hostapd does not recognise because
    /// `#` is not its first character.
    LineMalformed,
    /// White space around the name of a setting, as in `wpa = 2`. The program does
    /// not recognise the name; the setting has no effect.
    KeySpaces,
    /// The crate does not know this setting. Nothing was concluded from it.
    KeyUnknown,
    /// The setting concerns security, but the crate does not judge it.
    SettingNotJudged,
    /// The setting replaces an earlier value for the same network, or a passphrase
    /// and a computed key replace each other. The last one counts.
    SettingRepeated(Field),
    /// The program refuses the value. The setting is treated as unknown.
    ValueMalformed(Field),
    /// The number has no documented meaning.
    ValueOutOfRange(Field),
    /// Not a plain number. hostapd reads the digits at its beginning, or 0 if there
    /// are none, and gives no error.
    NumberUnclear(Field),
    /// The value is valid, but the crate does not judge what it stands for.
    ValueNotJudged(Field),
    /// The SSID is in quotes, which hostapd takes as a part of the name.
    SsidQuotes,

    /// Open network: no encryption, no authentication.
    Open,
    /// Open network, although there are settings that look like protection.
    OpenDespiteSettings,
    /// 802.1X login without WPA. The traffic has no encryption or WEP.
    Dot1xWithoutWpa,
    /// WEP.
    Wep,
    /// A WEP key in a WPA network. hostapd refuses this; wpa_supplicant ignores
    /// the key.
    WepWithWpa,
    /// The first version of WPA is allowed.
    Wpa1,
    /// TKIP is allowed.
    Tkip,
    /// No cipher is set. hostapd then uses TKIP, unless it was built without it.
    TkipByDefault,
    /// `proto`, `pairwise` or `group` is not set. The defaults of wpa_supplicant
    /// accept WPA1 or TKIP, unless it was built without TKIP.
    LegacyByDefault,
    /// Passphrase with WPA2 only. A recorded login allows guessing offline.
    PskOnly,
    /// WPA2 and WPA3 with a passphrase side by side. Devices can be led to the
    /// weaker one.
    Transition,
    /// OWE encrypts, but nobody proves an identity.
    OweUnauthenticated,
    /// wpa_supplicant may join an open network instead of an OWE one, because
    /// `owe_only=1` is missing.
    OweFallback,
    /// Management frames are not protected.
    MfpOff,
    /// Management frames are protected only if the other side supports it.
    MfpOptional,
    /// A network with SAE or OWE only, which does not require the protection of
    /// management frames.
    MfpNotRequired,
    /// WPA with 802.1X, but `ieee8021x=1` is missing. hostapd does not answer the
    /// logins.
    EapWithoutIeee8021x,
    /// The operating class is in the 6 GHz band, and this network is open or has
    /// WPA1, TKIP, a passphrase with WPA2, or no required protection of management
    /// frames. hostapd refuses that.
    SixGhzRefused,
    /// The `driver` is not for Wi-Fi, so the networks were not judged. Single lines
    /// were.
    NotWifi,

    /// The secret is a published example.
    SecretExample(Field),
    /// The secret is shorter than 12 characters, has only digits and fewer than 20
    /// of them, or uses fewer than 5 different characters.
    SecretWeak(Field),
    /// The secret is in another place or in a form that the crate does not judge.
    SecretNotJudged(Field),
    /// The network needs this secret, and none is given.
    SecretMissing(Field),
    /// The passphrase is in a comment next to the computed key, as `wpa_passphrase`
    /// writes it.
    PassphraseInComment,

    /// WPS is on.
    Wps,
    /// WPS with a PIN on a label, which does not change.
    WpsLabel,
    /// The PIN of the access point is a published example, and setup is not locked.
    ApPinExample,
    /// The PIN of the access point does not change, and setup is not locked. Whoever
    /// has it gets the passphrase.
    ApPinStatic,
    /// There is a PIN of the access point, but `ap_setup_locked` is set.
    ApPinLocked,
    /// The access point forwards frames between its clients.
    ClientsNotIsolated,
    /// Members of a group other than root control the program.
    ControlGroup,
    /// The control interface uses UDP, so any local program can reach it, and with
    /// some builds the network.
    ControlUdp,

    /// wpa_supplicant may rewrite the file, secrets included.
    UpdateConfig,
    /// There is no `network` block.
    NoNetworks,
    /// The line looks like the start of a block, but is not written as
    /// wpa_supplicant expects it. What follows up to `}` or the next block was not
    /// judged.
    BlockUnclear,
    /// The block has no `}`.
    BlockNotClosed,
    /// A `cred` or `identity` block. Its contents were not judged.
    BlockNotJudged,
    /// `mode` is not 0, so this is not a network to join. It was judged like one.
    NotStation,
    /// Login with certificates, but neither `ca_cert` nor `ca_path`. The server is
    /// not verified; any access point with this name can ask for the login.
    CaMissing,
    /// The name of the server is not checked. Any server with a certificate from
    /// the same authority is accepted.
    ServerNameMissing,
    /// A login method that does not authenticate the server.
    EapMethodWeak,

    /// The block names no network and accepts one without WPA, so the client joins any
    /// network of that kind, whoever offers it.
    SsidAny,
    /// A network without WPA has a higher `priority` than a protected one. While both
    /// are in reach, the client tries the unprotected one first.
    WeakPreferred,
    /// `auto_interworking` selects networks from `cred` blocks, also those that no
    /// `network` block names.
    JoinsByCredential,
    /// The program loads code from this file. Only root should be able to replace it.
    LibraryPath(Field),
    /// The program loads code from a place where other users can usually write.
    LibraryPathWritable(Field),
    /// The value makes every login fail: `probe://`, or `hash://` in a wrong form. A
    /// removed line would make the login work without a check of the server, so
    /// correct the value.
    CaUnusable(Field),
    /// The login inside the tunnel uses certificates, but neither `ca_cert2` nor
    /// `ca_path2` is set. The inner server is not verified.
    InnerCaMissing,
    /// TLS 1.0 or 1.1 is switched on for the login, or nothing newer is left.
    TlsOld(Field),
    /// A check of the TLS connection is relaxed: expired certificates, signatures with
    /// MD5 or unsafe renegotiation are accepted.
    TlsCheckRelaxed(Field),
    /// A success message counts without a login. This is meant for cable.
    CannedSuccess,
    /// PEAP does not need a login inside the tunnel. A server that nobody checked can
    /// leave it out.
    InnerAuthOff,
    /// The password may be sent as it is inside the tunnel, and nobody checks who is at
    /// its other end.
    InnerPlaintextUnverified,
    /// The password may be sent as it is inside the tunnel. The verified server sees it.
    InnerPlaintext,
    /// The key for later logins (PAC) may come from a server that was not checked. So
    /// anybody can ask for a login, in spite of `ca_cert`.
    PacUnauthenticated,
    /// The login name is sent before the tunnel exists, because there is no
    /// `anonymous_identity`.
    IdentityClear,
}

impl FindingKind {
    const fn describe(self) -> (Severity, &'static str, &'static str) {
        use Severity::{High, Info, Low, Medium};
        match self {
            Self::Utf16 => (High, "HCA-UTF16", "text is UTF-16, not judged"),
            Self::ByteOrderMark => (
                Medium,
                "HCA-BYTE-ORDER-MARK",
                "text starts with a byte order mark",
            ),
            Self::ControlCharacter => (
                Medium,
                "HCA-CONTROL-CHAR",
                "line has a control character",
            ),
            Self::CarriageReturn => (
                Medium,
                "HCA-CARRIAGE-RETURN",
                "lines end with a carriage return, which hostapd adds to the value",
            ),
            Self::LineTooLong => (
                Medium,
                "HCA-LINE-TOO-LONG",
                "line is too long and is cut",
            ),
            Self::LineMalformed => (
                Medium,
                "HCA-LINE-MALFORMED",
                "not a setting and not a comment",
            ),
            Self::KeySpaces => (
                Medium,
                "HCA-KEY-SPACES",
                "white space around the name, setting has no effect",
            ),
            Self::KeyUnknown => (Low, "HCA-KEY-UNKNOWN", "unknown setting, not judged"),
            Self::SettingNotJudged => (
                Info,
                "HCA-SETTING-NOT-JUDGED",
                "setting concerns security but is not judged",
            ),
            Self::SettingRepeated(_) => (
                Medium,
                "HCA-SETTING-REPEATED",
                "replaces an earlier value",
            ),
            Self::ValueMalformed(_) => (Medium, "HCA-VALUE-MALFORMED", "value is refused"),
            Self::ValueOutOfRange(_) => (
                Medium,
                "HCA-VALUE-RANGE",
                "value has no documented meaning",
            ),
            Self::NumberUnclear(_) => (
                Medium,
                "HCA-NUMBER-UNCLEAR",
                "not a plain number, may be read as another one",
            ),
            Self::ValueNotJudged(_) => (Low, "HCA-VALUE-NOT-JUDGED", "value is not judged"),
            Self::SsidQuotes => (Low, "HCA-SSID-QUOTES", "quotes become a part of the SSID"),
            Self::Open => (High, "HCA-OPEN", "open network, no encryption"),
            Self::OpenDespiteSettings => (
                High,
                "HCA-OPEN-DESPITE-SETTINGS",
                "open network, the settings for its protection have no effect",
            ),
            Self::Dot1xWithoutWpa => (
                High,
                "HCA-DOT1X-WITHOUT-WPA",
                "802.1X without WPA, no encryption or WEP",
            ),
            Self::Wep => (High, "HCA-WEP", "WEP gives no protection"),
            Self::WepWithWpa => (Medium, "HCA-WEP-WITH-WPA", "WEP key in a WPA network"),
            Self::Wpa1 => (Medium, "HCA-WPA1", "WPA1 is allowed"),
            Self::Tkip => (Medium, "HCA-TKIP", "TKIP is allowed"),
            Self::TkipByDefault => (
                Medium,
                "HCA-TKIP-DEFAULT",
                "no cipher is set, the default is TKIP",
            ),
            Self::LegacyByDefault => (
                Medium,
                "HCA-LEGACY-DEFAULT",
                "defaults accept WPA1 or TKIP",
            ),
            Self::PskOnly => (Low, "HCA-PSK-ONLY", "passphrase without WPA3"),
            Self::Transition => (Low, "HCA-TRANSITION", "WPA2 is allowed next to WPA3"),
            Self::OweUnauthenticated => (
                Low,
                "HCA-OWE-UNAUTHENTICATED",
                "OWE encrypts but authenticates nobody",
            ),
            Self::OweFallback => (
                Medium,
                "HCA-OWE-FALLBACK",
                "an open network is accepted in place of OWE",
            ),
            Self::MfpOff => (Low, "HCA-MFP-OFF", "management frames are not protected"),
            Self::MfpOptional => (
                Info,
                "HCA-MFP-OPTIONAL",
                "protection of management frames is optional",
            ),
            Self::MfpNotRequired => (
                Low,
                "HCA-MFP-NOT-REQUIRED",
                "SAE or OWE without required protection of management frames",
            ),
            Self::EapWithoutIeee8021x => (
                Medium,
                "HCA-EAP-WITHOUT-IEEE8021X",
                "802.1X logins need ieee8021x=1",
            ),
            Self::SixGhzRefused => (
                Medium,
                "HCA-6GHZ-REFUSED",
                "network is not allowed in the 6 GHz band",
            ),
            Self::NotWifi => (
                Info,
                "HCA-NOT-WIFI",
                "driver is not for Wi-Fi, networks not judged",
            ),
            Self::SecretExample(_) => (
                High,
                "HCA-SECRET-EXAMPLE",
                "secret is a published example",
            ),
            Self::SecretWeak(_) => (Medium, "HCA-SECRET-WEAK", "secret is easy to guess"),
            Self::SecretNotJudged(_) => (Info, "HCA-SECRET-NOT-JUDGED", "secret is not judged"),
            Self::SecretMissing(_) => (
                Medium,
                "HCA-SECRET-MISSING",
                "needed secret is missing",
            ),
            Self::PassphraseInComment => (
                Low,
                "HCA-PASSPHRASE-IN-COMMENT",
                "passphrase in a comment",
            ),
            Self::Wps => (Medium, "HCA-WPS", "WPS is on"),
            Self::WpsLabel => (Low, "HCA-WPS-LABEL", "WPS with a PIN on a label"),
            Self::ApPinExample => (
                High,
                "HCA-AP-PIN-EXAMPLE",
                "WPS PIN of the access point is a published example",
            ),
            Self::ApPinStatic => (
                Medium,
                "HCA-AP-PIN-STATIC",
                "WPS PIN of the access point never changes",
            ),
            Self::ApPinLocked => (
                Low,
                "HCA-AP-PIN-LOCKED",
                "WPS PIN of the access point is set, but setup is locked",
            ),
            Self::ClientsNotIsolated => (
                Info,
                "HCA-CLIENTS-NOT-ISOLATED",
                "clients can reach each other",
            ),
            Self::ControlGroup => (
                Low,
                "HCA-CONTROL-GROUP",
                "a group other than root has control",
            ),
            Self::ControlUdp => (Medium, "HCA-CONTROL-UDP", "control interface over UDP"),
            Self::UpdateConfig => (
                Info,
                "HCA-UPDATE-CONFIG",
                "wpa_supplicant may rewrite this file",
            ),
            Self::NoNetworks => (Low, "HCA-NO-NETWORKS", "no network block"),
            Self::BlockUnclear => (
                High,
                "HCA-BLOCK-UNCLEAR",
                "block is not recognised, contents not judged",
            ),
            Self::BlockNotClosed => (Medium, "HCA-BLOCK-NOT-CLOSED", "block has no end"),
            Self::BlockNotJudged => (
                Low,
                "HCA-BLOCK-NOT-JUDGED",
                "contents of this block are not judged",
            ),
            Self::NotStation => (
                Info,
                "HCA-NOT-STATION",
                "not a network to join, judged like one",
            ),
            Self::CaMissing => (High, "HCA-CA-MISSING", "login server is not verified"),
            Self::ServerNameMissing => (
                Medium,
                "HCA-SERVER-NAME-MISSING",
                "name of the login server is not checked",
            ),
            Self::EapMethodWeak => (
                High,
                "HCA-EAP-METHOD-WEAK",
                "login method does not authenticate the server",
            ),
            Self::SsidAny => (
                High,
                "HCA-SSID-ANY",
                "no ssid, any network without WPA is joined",
            ),
            Self::WeakPreferred => (
                Medium,
                "HCA-WEAK-PREFERRED",
                "network without WPA is preferred to a protected one",
            ),
            Self::JoinsByCredential => (
                Low,
                "HCA-JOINS-BY-CREDENTIAL",
                "networks are joined because of a cred block",
            ),
            Self::LibraryPath(_) => (
                Info,
                "HCA-LIBRARY-PATH",
                "program code is loaded from this file",
            ),
            Self::LibraryPathWritable(_) => (
                Medium,
                "HCA-LIBRARY-PATH-WRITABLE",
                "program code is loaded from a place where others can write",
            ),
            Self::CaUnusable(_) => (
                Medium,
                "HCA-CA-UNUSABLE",
                "every login fails, correct the value but do not remove the check",
            ),
            Self::InnerCaMissing => (
                Medium,
                "HCA-INNER-CA-MISSING",
                "server of the inner login is not verified",
            ),
            Self::TlsOld(_) => (Medium, "HCA-TLS-OLD", "TLS 1.0 or 1.1 is allowed"),
            Self::TlsCheckRelaxed(_) => (
                Medium,
                "HCA-TLS-CHECK-WEAK",
                "a check of the TLS connection is relaxed",
            ),
            Self::CannedSuccess => (
                Medium,
                "HCA-CANNED-SUCCESS",
                "success without a login is accepted",
            ),
            Self::InnerAuthOff => (
                Medium,
                "HCA-INNER-AUTH-OFF",
                "login inside the tunnel is not required",
            ),
            Self::InnerPlaintextUnverified => (
                High,
                "HCA-INNER-PLAINTEXT-UNVERIFIED",
                "an unverified server can get the password itself",
            ),
            Self::InnerPlaintext => (
                Info,
                "HCA-INNER-PLAINTEXT",
                "the login server can get the password itself",
            ),
            Self::PacUnauthenticated => (
                High,
                "HCA-PAC-UNAUTHENTICATED",
                "key for later logins is accepted from an unverified server",
            ),
            Self::IdentityClear => (Info, "HCA-IDENTITY-CLEAR", "login name is sent in clear"),
        }
    }

    /// The stable identifier of this kind.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.describe().1
    }

    /// How serious this kind is.
    #[must_use]
    pub const fn severity(self) -> Severity {
        self.describe().0
    }

    /// The setting that this kind names.
    #[must_use]
    pub const fn field(self) -> Option<Field> {
        match self {
            Self::SettingRepeated(field)
            | Self::ValueMalformed(field)
            | Self::ValueOutOfRange(field)
            | Self::NumberUnclear(field)
            | Self::ValueNotJudged(field)
            | Self::SecretExample(field)
            | Self::SecretWeak(field)
            | Self::SecretNotJudged(field)
            | Self::SecretMissing(field)
            | Self::LibraryPath(field)
            | Self::LibraryPathWritable(field)
            | Self::CaUnusable(field)
            | Self::TlsOld(field)
            | Self::TlsCheckRelaxed(field) => Some(field),
            _ => None,
        }
    }
}

impl fmt::Display for FindingKind {
    /// For example `wpa_passphrase: secret is easy to guess`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(field) = self.field() {
            write!(f, "{field}: ")?;
        }
        f.write_str(self.describe().2)
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// Where.
    pub location: Location,
}

impl Finding {
    pub(crate) const fn new(kind: FindingKind, line: u32, network: u32) -> Self {
        Self {
            kind,
            location: Location::new(line, network),
        }
    }

    /// How serious it is.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }
}

impl fmt::Display for Finding {
    /// For example `[high] HCA-OPEN: line 1, network 1: open network, no
    /// encryption`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] {}: {}: {}",
            self.severity(),
            self.kind.code(),
            self.location,
            self.kind
        )
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity). Findings about single
/// lines come in reading order. Those that need a whole network follow where that
/// network ends, and those that need the whole text come last.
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
        self.highest = self.highest.max(Some(finding.severity()));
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

    /// Whether a finding of this kind was found. `None` if none is stored, but
    /// some findings did not fit.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> Option<bool> {
        if self.iter().any(|finding| finding.kind == kind) {
            Some(true)
        } else if self.dropped == 0 {
            Some(false)
        } else {
            None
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
    fn messages() {
        assert_eq!(
            Finding::new(FindingKind::SecretWeak(Field::WpaPassphrase), 7, 2).to_string(),
            "[medium] HCA-SECRET-WEAK: line 7, network 2: wpa_passphrase: secret is easy to guess"
        );
        assert_eq!(
            Finding::new(FindingKind::Utf16, 0, 0).to_string(),
            "[high] HCA-UTF16: configuration: text is UTF-16, not judged"
        );
        assert_eq!(Location::new(3, 0).to_string(), "line 3");
        assert_eq!(Location::new(0, 1).to_string(), "network 1");
        assert_eq!(Location::new(0, 1).line(), None);
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut findings = Findings::<1>::new();
        assert!(findings.is_empty());
        assert_eq!(findings.contains(FindingKind::Open), Some(false));
        findings.push(Finding::new(FindingKind::PskOnly, 1, 1));
        findings.push(Finding::new(FindingKind::Open, 2, 2));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.contains(FindingKind::PskOnly), Some(true));
        assert_eq!(findings.contains(FindingKind::Open), None);
        assert_eq!(findings.highest_severity(), Some(Severity::High));

        let mut none = Findings::<0>::new();
        none.push(Finding::new(FindingKind::Tkip, 1, 1));
        assert!(!none.is_empty());
        assert_eq!(none.highest_severity(), Some(Severity::Medium));
    }

    #[test]
    fn less_protection_is_never_less_severe() {
        // The first of each pair protects less than the second, or as little.
        for (less, more) in [
            (FindingKind::Open, FindingKind::OweUnauthenticated),
            (FindingKind::OpenDespiteSettings, FindingKind::Open),
            (FindingKind::Dot1xWithoutWpa, FindingKind::Wpa1),
            (FindingKind::Wep, FindingKind::Tkip),
            (FindingKind::TkipByDefault, FindingKind::Tkip),
            (FindingKind::LegacyByDefault, FindingKind::Tkip),
            (FindingKind::LegacyByDefault, FindingKind::Wpa1),
            (FindingKind::Tkip, FindingKind::PskOnly),
            (FindingKind::PskOnly, FindingKind::Transition),
            (FindingKind::OweFallback, FindingKind::OweUnauthenticated),
            (FindingKind::MfpOff, FindingKind::MfpNotRequired),
            (FindingKind::MfpOff, FindingKind::MfpOptional),
            (FindingKind::EapMethodWeak, FindingKind::CaMissing),
            (FindingKind::CaMissing, FindingKind::ServerNameMissing),
            (FindingKind::ApPinExample, FindingKind::ApPinStatic),
            (FindingKind::ApPinStatic, FindingKind::ApPinLocked),
            (FindingKind::SsidAny, FindingKind::Open),
            (FindingKind::Open, FindingKind::WeakPreferred),
            (FindingKind::CaMissing, FindingKind::CaUnusable(Field::CaCert)),
            (FindingKind::CaMissing, FindingKind::InnerCaMissing),
            // `ca_cert` does not help against a server that offers a new PAC.
            (FindingKind::PacUnauthenticated, FindingKind::CaMissing),
            (
                FindingKind::InnerPlaintextUnverified,
                FindingKind::InnerPlaintext,
            ),
            (
                FindingKind::LibraryPathWritable(Field::LoadDynamicEap),
                FindingKind::LibraryPath(Field::LoadDynamicEap),
            ),
        ] {
            assert!(less.severity() >= more.severity(), "{less:?} {more:?}");
        }
    }

    /// Every kind. A new one belongs here and into the tables of the README.
    #[test]
    fn codes_are_unique() {
        let all = [
            FindingKind::Utf16,
            FindingKind::ByteOrderMark,
            FindingKind::ControlCharacter,
            FindingKind::CarriageReturn,
            FindingKind::LineTooLong,
            FindingKind::LineMalformed,
            FindingKind::KeySpaces,
            FindingKind::KeyUnknown,
            FindingKind::SettingNotJudged,
            FindingKind::SettingRepeated(Field::Wpa),
            FindingKind::ValueMalformed(Field::Wpa),
            FindingKind::ValueOutOfRange(Field::Wpa),
            FindingKind::NumberUnclear(Field::Wpa),
            FindingKind::ValueNotJudged(Field::Wpa),
            FindingKind::SsidQuotes,
            FindingKind::Open,
            FindingKind::OpenDespiteSettings,
            FindingKind::Dot1xWithoutWpa,
            FindingKind::Wep,
            FindingKind::WepWithWpa,
            FindingKind::Wpa1,
            FindingKind::Tkip,
            FindingKind::TkipByDefault,
            FindingKind::LegacyByDefault,
            FindingKind::PskOnly,
            FindingKind::Transition,
            FindingKind::OweUnauthenticated,
            FindingKind::OweFallback,
            FindingKind::MfpOff,
            FindingKind::MfpOptional,
            FindingKind::MfpNotRequired,
            FindingKind::EapWithoutIeee8021x,
            FindingKind::SixGhzRefused,
            FindingKind::NotWifi,
            FindingKind::SecretExample(Field::Wpa),
            FindingKind::SecretWeak(Field::Wpa),
            FindingKind::SecretNotJudged(Field::Wpa),
            FindingKind::SecretMissing(Field::Wpa),
            FindingKind::PassphraseInComment,
            FindingKind::Wps,
            FindingKind::WpsLabel,
            FindingKind::ApPinExample,
            FindingKind::ApPinStatic,
            FindingKind::ApPinLocked,
            FindingKind::ClientsNotIsolated,
            FindingKind::ControlGroup,
            FindingKind::ControlUdp,
            FindingKind::UpdateConfig,
            FindingKind::NoNetworks,
            FindingKind::BlockUnclear,
            FindingKind::BlockNotClosed,
            FindingKind::BlockNotJudged,
            FindingKind::NotStation,
            FindingKind::CaMissing,
            FindingKind::ServerNameMissing,
            FindingKind::EapMethodWeak,
            FindingKind::SsidAny,
            FindingKind::WeakPreferred,
            FindingKind::JoinsByCredential,
            FindingKind::LibraryPath(Field::LoadDynamicEap),
            FindingKind::LibraryPathWritable(Field::LoadDynamicEap),
            FindingKind::CaUnusable(Field::CaCert),
            FindingKind::InnerCaMissing,
            FindingKind::TlsOld(Field::Phase1),
            FindingKind::TlsCheckRelaxed(Field::Phase1),
            FindingKind::CannedSuccess,
            FindingKind::InnerAuthOff,
            FindingKind::InnerPlaintextUnverified,
            FindingKind::InnerPlaintext,
            FindingKind::PacUnauthenticated,
            FindingKind::IdentityClear,
        ];
        for (index, kind) in all.iter().enumerate() {
            assert!(kind.code().starts_with("HCA-"));
            assert!(all[..index].iter().all(|other| other.code() != kind.code()));
        }
    }
}
