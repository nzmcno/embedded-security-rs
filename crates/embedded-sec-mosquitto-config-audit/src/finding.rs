//! Results of an audit.

use core::fmt;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// Narrower or less likely; check that it is intended.
    Low,
    /// A protection is missing or does not work, or a broker of the version in
    /// question refuses the line.
    Medium,
    /// Somebody may get in without a login, or the input was not evaluated
    /// completely.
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

/// One of the two texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    /// The text of `mosquitto.conf`.
    Config,
    /// The text of the ACL file.
    Acl,
}

/// Place in one of the two texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Location {
    source: Source,
    // 0 stands for the text as a whole.
    line: u32,
}

impl Location {
    /// The configuration as a whole.
    pub(crate) const CONFIG: Self = Self::new(Source::Config, 0);
    /// The ACL file as a whole.
    pub(crate) const ACL: Self = Self::new(Source::Acl, 0);

    pub(crate) const fn new(source: Source, line: u32) -> Self {
        Self { source, line }
    }

    /// The text that is meant.
    #[must_use]
    pub const fn source(&self) -> Source {
        self.source
    }

    /// Line in that text, counted from 1. `None` for findings about the text as a
    /// whole.
    #[must_use]
    pub const fn line(&self) -> Option<u32> {
        if self.line == 0 {
            None
        } else {
            Some(self.line)
        }
    }
}

impl fmt::Display for Location {
    /// For example `line 7`, `ACL line 3` or `configuration`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.source, self.line) {
            (Source::Config, 0) => f.write_str("configuration"),
            (Source::Config, line) => write!(f, "line {line}"),
            (Source::Acl, 0) => f.write_str("ACL file"),
            (Source::Acl, line) => write!(f, "ACL line {line}"),
        }
    }
}

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// The text has a NUL byte. The broker loses what follows. This crate stops
    /// reading there.
    NulByte,
    /// The text starts with a byte order mark, which the broker takes as a part of
    /// the first word.
    ByteOrderMark,
    /// There are spaces before `#`. Only a `#` at the very start of a line begins a
    /// comment; the broker refuses this line.
    CommentIndented,
    /// The first word of the line contains a tab. Only spaces separate words; the
    /// broker refuses the line.
    TabInWord,
    /// The broker does not know this option and does not start.
    OptionUnknown,
    /// Not every version in question knows this option or access word. One that
    /// does not know it does not start.
    OptionVersion,
    /// The option is deprecated in version 2.1.
    OptionDeprecated,
    /// The option stands before the line it depends on, or
    /// `per_listener_settings` stands after a line that depends on it. The broker
    /// does not start.
    OptionMisplaced,
    /// The option is given again for the same thing. Medium if a version in
    /// question refuses that, otherwise the last value counts.
    OptionRepeated,
    /// The option belongs to a default listener that the broker does not open, so
    /// it has no effect.
    OptionWithoutListener,
    /// The option has no value.
    ValueMissing,
    /// The broker refuses the value, or versions read it differently.
    ValueMalformed,
    /// The broker reads more files here. What they say is not known, and can
    /// change every other result.
    IncludeNotSeen,
    /// More listeners than the capacity. The rest was not evaluated.
    TooManyListeners,
    /// There is no listener. Mosquitto 1.x then accepts connections on port 1883
    /// from everywhere, 2.x from this machine only.
    ListenerMissing,
    /// There is no listener, so the broker accepts connections from this machine
    /// only.
    LocalOnly,
    /// A listener option stands before the first `listener`. It makes the broker
    /// open port 1883 on all interfaces in addition.
    ListenerImplicit,
    /// The listener has no TLS. Passwords and messages can be read on the way.
    ListenerWithoutTls,
    /// The TLS options do not fit together. The broker does not start or, with 1.6,
    /// starts this listener without TLS.
    TlsIncomplete,
    /// Clients may use TLS 1.1.
    TlsVersionOld,
    /// `psk_hint` without `psk_file` or plugin, or `psk_file` without a listener
    /// with `psk_hint`.
    PskIncomplete,
    /// Options for client certificates have no effect, as the listener has no TLS.
    CertificateWithoutTls,
    /// The user name is to come from the certificate, but none is requested.
    /// Nobody gets in.
    CertificateNotRequested,
    /// A client certificate is required, but there is no authority to check it.
    /// Nobody gets in.
    CertificateWithoutCa,
    /// There is a certificate authority, but client certificates are not required.
    CaUnused,
    /// A client certificate is required, but a client can log in under another
    /// name than the one in its certificate.
    CertificateNotLinked,
    /// Any web page may connect through the browser of a visitor.
    WebsocketsOrigin,
    /// The HTTP interface shows status and listeners without a login.
    HttpApi,
    /// Clients without a user name are accepted.
    AnonymousAllowed,
    /// Any user name is accepted, whatever the password.
    NamesUnchecked,
    /// Who gets in depends on the version of the broker or on a plugin.
    LoginUnclear,
    /// No client can log in: anonymous clients are refused, and there is nothing
    /// to check a password with.
    LoginNobody,
    /// A plugin is loaded. Whether it checks logins or topics is not known.
    PluginDecides,
    /// There is no ACL file. Every client that is logged in may read and write all
    /// topics.
    AclNone,
    /// An ACL file is configured, but its text was not given, or there are several
    /// and only one text.
    AclNotSupplied,
    /// The text of an ACL file was given, but the configuration does not use one.
    AclUnused,
    /// The control interface of the broker below `$CONTROL/broker` is switched on.
    ControlApi,
    /// A listener accepts any number of connections. Reported once.
    NoConnectionLimit,
    /// There is no limit for the size of a message.
    NoMessageLimit,
    /// The bridge lacks an address, a topic or a part of its preshared key, or
    /// mixes a preshared key with certificates. The broker does not start.
    BridgeIncomplete,
    /// The bridge has no TLS. Its password and all messages can be read on the way.
    BridgeWithoutTls,
    /// The bridge does not check the name of the other broker.
    BridgeInsecure,
    /// The file contains a password or key of the bridge.
    BridgeSecret,
    /// The bridge carries all topics. Medium if the other broker can write them;
    /// the ACL does not apply to a bridge.
    BridgeAllTopics,
    /// The other broker can write `$CONTROL` topics.
    BridgeControl,
    /// The broker refuses this line of the ACL file and does not start.
    AclLineInvalid,
    /// The ACL file has no rule, so nobody can read or write anything.
    AclEmpty,
    /// An access word stands alone. It is taken as the name of a topic, which can
    /// be read and written.
    AclAccessWord,
    /// The rule consists of wildcards only.
    AclAllTopics,
    /// The rule allows writing to `$CONTROL` topics, which administer the broker
    /// and its plugins.
    AclControl,
    /// The rule allows writing to `$SYS` topics. The broker refuses that anyway,
    /// except for the connection state of bridges.
    AclSys,
    /// The rule is for clients without a user name. It does not apply to others.
    AclAnonymous,
    /// Rules for clients without a user name, but no such client gets in. Reported
    /// once.
    AclAnonymousUnused,
    /// A `pattern` without `%c` and `%u` gives everybody the same topics.
    AclPatternFixed,
    /// `%c` or `%u` is only a part of a topic level. Up to 2.0 it is replaced,
    /// since 2.1 it is taken literally.
    AclPlaceholder,
    /// The `pattern` depends on the client id alone, which a client chooses.
    AclClientId,
    /// `pattern deny` does not bind a user with a rule of its own for the topic.
    AclPatternDeny,
}

impl FindingKind {
    /// Returns the stable identifier of this kind.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NulByte => "MOSQ-NUL-BYTE",
            Self::ByteOrderMark => "MOSQ-BYTE-ORDER-MARK",
            Self::CommentIndented => "MOSQ-COMMENT-INDENTED",
            Self::TabInWord => "MOSQ-TAB",
            Self::OptionUnknown => "MOSQ-OPTION-UNKNOWN",
            Self::OptionVersion => "MOSQ-OPTION-VERSION",
            Self::OptionDeprecated => "MOSQ-OPTION-DEPRECATED",
            Self::OptionMisplaced => "MOSQ-OPTION-MISPLACED",
            Self::OptionRepeated => "MOSQ-OPTION-REPEATED",
            Self::OptionWithoutListener => "MOSQ-OPTION-NO-LISTENER",
            Self::ValueMissing => "MOSQ-VALUE-MISSING",
            Self::ValueMalformed => "MOSQ-VALUE-MALFORMED",
            Self::IncludeNotSeen => "MOSQ-INCLUDE",
            Self::TooManyListeners => "MOSQ-TOO-MANY-LISTENERS",
            Self::ListenerMissing => "MOSQ-LISTENER-MISSING",
            Self::LocalOnly => "MOSQ-LOCAL-ONLY",
            Self::ListenerImplicit => "MOSQ-LISTENER-IMPLICIT",
            Self::ListenerWithoutTls => "MOSQ-LISTENER-PLAIN",
            Self::TlsIncomplete => "MOSQ-TLS-INCOMPLETE",
            Self::TlsVersionOld => "MOSQ-TLS-VERSION",
            Self::PskIncomplete => "MOSQ-PSK-INCOMPLETE",
            Self::CertificateWithoutTls => "MOSQ-CERT-NO-TLS",
            Self::CertificateNotRequested => "MOSQ-CERT-NOT-REQUESTED",
            Self::CertificateWithoutCa => "MOSQ-CERT-NO-CA",
            Self::CaUnused => "MOSQ-CA-UNUSED",
            Self::CertificateNotLinked => "MOSQ-CERT-NOT-LINKED",
            Self::WebsocketsOrigin => "MOSQ-WEBSOCKETS-ORIGIN",
            Self::HttpApi => "MOSQ-HTTP-API",
            Self::AnonymousAllowed => "MOSQ-ANONYMOUS",
            Self::NamesUnchecked => "MOSQ-NAMES-UNCHECKED",
            Self::LoginUnclear => "MOSQ-LOGIN-UNCLEAR",
            Self::LoginNobody => "MOSQ-LOGIN-NOBODY",
            Self::PluginDecides => "MOSQ-PLUGIN",
            Self::AclNone => "MOSQ-ACL-NONE",
            Self::AclNotSupplied => "MOSQ-ACL-NOT-SUPPLIED",
            Self::AclUnused => "MOSQ-ACL-UNUSED",
            Self::ControlApi => "MOSQ-CONTROL-API",
            Self::NoConnectionLimit => "MOSQ-LIMIT-CONNECTIONS",
            Self::NoMessageLimit => "MOSQ-LIMIT-MESSAGE",
            Self::BridgeIncomplete => "MOSQ-BRIDGE-INCOMPLETE",
            Self::BridgeWithoutTls => "MOSQ-BRIDGE-PLAIN",
            Self::BridgeInsecure => "MOSQ-BRIDGE-INSECURE",
            Self::BridgeSecret => "MOSQ-BRIDGE-SECRET",
            Self::BridgeAllTopics => "MOSQ-BRIDGE-TOPIC",
            Self::BridgeControl => "MOSQ-BRIDGE-CONTROL",
            Self::AclLineInvalid => "MOSQ-ACL-LINE",
            Self::AclEmpty => "MOSQ-ACL-EMPTY",
            Self::AclAccessWord => "MOSQ-ACL-ACCESS-WORD",
            Self::AclAllTopics => "MOSQ-ACL-BROAD",
            Self::AclControl => "MOSQ-ACL-CONTROL",
            Self::AclSys => "MOSQ-ACL-SYS",
            Self::AclAnonymous => "MOSQ-ACL-ANONYMOUS",
            Self::AclAnonymousUnused => "MOSQ-ACL-ANONYMOUS-UNUSED",
            Self::AclPatternFixed => "MOSQ-ACL-PATTERN-FIXED",
            Self::AclPlaceholder => "MOSQ-ACL-PLACEHOLDER",
            Self::AclClientId => "MOSQ-ACL-CLIENT-ID",
            Self::AclPatternDeny => "MOSQ-ACL-PATTERN-DENY",
        }
    }
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NulByte => "NUL byte, the rest of the text was not evaluated",
            Self::ByteOrderMark => "text starts with a byte order mark",
            Self::CommentIndented => "spaces before #, this is not a comment",
            Self::TabInWord => "tab in the first word, only spaces separate words",
            Self::OptionUnknown => "unknown option",
            Self::OptionVersion => "not known to every version in question",
            Self::OptionDeprecated => "deprecated in version 2.1",
            Self::OptionMisplaced => "not allowed at this place",
            Self::OptionRepeated => "given again, refused or the last one counts",
            Self::OptionWithoutListener => "belongs to a listener that is not opened",
            Self::ValueMissing => "no value",
            Self::ValueMalformed => "value is refused or read differently",
            Self::IncludeNotSeen => "includes files that were not evaluated",
            Self::TooManyListeners => "more listeners than can be evaluated",
            Self::ListenerMissing => "no listener, version 1.x opens port 1883 for everybody",
            Self::LocalOnly => "no listener, only this machine can connect",
            Self::ListenerImplicit => "option before the first listener also opens port 1883",
            Self::ListenerWithoutTls => "listener has no TLS",
            Self::TlsIncomplete => "TLS options do not fit together",
            Self::TlsVersionOld => "TLS 1.1 is allowed",
            Self::PskIncomplete => "psk_hint and psk_file only work together",
            Self::CertificateWithoutTls => "certificate options have no effect without TLS",
            Self::CertificateNotRequested => "no client certificate is requested, nobody gets in",
            Self::CertificateWithoutCa => "no authority for client certificates, nobody gets in",
            Self::CaUnused => "client certificates are not required",
            Self::CertificateNotLinked => "user name is not taken from the certificate",
            Self::WebsocketsOrigin => "websockets accept connections from any web page",
            Self::HttpApi => "HTTP interface needs no login",
            Self::AnonymousAllowed => "clients without a user name are accepted",
            Self::NamesUnchecked => "any user name is accepted without a check",
            Self::LoginUnclear => "who gets in depends on the version or a plugin",
            Self::LoginNobody => "nobody can log in",
            Self::PluginDecides => "decisions of plugins were not evaluated",
            Self::AclNone => "no ACL, clients may read and write all topics",
            Self::AclNotSupplied => "text of the ACL file was not given",
            Self::AclUnused => "configuration does not use the ACL file",
            Self::ControlApi => "control interface is switched on",
            Self::NoConnectionLimit => "no limit for connections",
            Self::NoMessageLimit => "no limit for the size of messages",
            Self::BridgeIncomplete => "bridge options are incomplete or do not fit together",
            Self::BridgeWithoutTls => "bridge has no TLS",
            Self::BridgeInsecure => "bridge does not check the name of the other broker",
            Self::BridgeSecret => "secret of a bridge in the file",
            Self::BridgeAllTopics => "bridge carries all topics",
            Self::BridgeControl => "other broker can write $CONTROL topics",
            Self::AclLineInvalid => "line is refused by the broker",
            Self::AclEmpty => "no rule, nothing can be read or written",
            Self::AclAccessWord => "access word alone is taken as a topic",
            Self::AclAllTopics => "rule covers all topics",
            Self::AclControl => "rule allows writing $CONTROL topics",
            Self::AclSys => "writing $SYS topics is refused anyway",
            Self::AclAnonymous => "rule for clients without a user name only",
            Self::AclAnonymousUnused => "rule for clients without a user name, but none gets in",
            Self::AclPatternFixed => "pattern gives everybody the same topics",
            Self::AclPlaceholder => "placeholder is not a whole level, literal since 2.1",
            Self::AclClientId => "pattern depends on the client id, which clients choose",
            Self::AclPatternDeny => "deny does not bind users with a rule of their own",
        })
    }
}

/// One result of an audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What was found.
    pub kind: FindingKind,
    /// Where. The first place if there are several. For a listener or bridge, the
    /// line that starts it.
    pub location: Location,
    /// The option on that line, as this crate's own table spells it. Never text
    /// from the input.
    pub option: Option<&'static str>,
    /// Another line involved, for example the one with `allow_anonymous`.
    pub related: Option<Location>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind, location: Location) -> Self {
        Self {
            severity,
            kind,
            location,
            option: None,
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn about(mut self, option: &'static str) -> Self {
        self.option = Some(option);
        self
    }

    pub(crate) const fn related_to(mut self, location: Option<Location>) -> Self {
        self.related = location;
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[high] MOSQ-ANONYMOUS: line 1: clients without a user name are
    /// accepted (see line 2)`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = self.kind.code();
        write!(f, "[{}] {code}: {}: ", self.severity, self.location)?;
        if let Some(option) = self.option {
            write!(f, "{option}: ")?;
        }
        write!(f, "{}", self.kind)?;
        if let Some(related) = self.related {
            write!(f, " (see {related})")?;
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
/// lines and bridges of the configuration come first, then those about listeners
/// and the whole configuration, then those about the ACL file.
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

    pub(crate) fn report(&mut self, severity: Severity, kind: FindingKind, location: Location) {
        self.push(Finding::new(severity, kind, location));
    }

    /// The stored findings.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// `true` if a finding of this kind is stored. Look at
    /// [`dropped`](Self::dropped) as well before relying on `false`.
    #[must_use]
    pub fn contains(&self, kind: FindingKind) -> bool {
        self.iter().any(|finding| finding.kind == kind)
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
        let line = |number| Location::new(Source::Config, number);
        let finding = Finding::new(Severity::High, FindingKind::AnonymousAllowed, line(1));
        assert_eq!(
            finding.related_to(Some(line(2))).to_string(),
            "[high] MOSQ-ANONYMOUS: line 1: clients without a user name are accepted (see line 2)"
        );
        let finding = Finding::new(Severity::Info, FindingKind::OptionDeprecated, line(4));
        assert_eq!(
            finding.about("port").counted(3).to_string(),
            "[info] MOSQ-OPTION-DEPRECATED: line 4: port: deprecated in version 2.1 (3 places)"
        );
        assert_eq!(Location::CONFIG.to_string(), "configuration");
        assert_eq!(Location::ACL.to_string(), "ACL file");
        assert_eq!(Location::new(Source::Acl, 3).to_string(), "ACL line 3");
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.report(Severity::High, FindingKind::NulByte, Location::CONFIG);
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.report(Severity::Info, FindingKind::LocalOnly, Location::CONFIG);
        one.report(Severity::Low, FindingKind::CaUnused, Location::CONFIG);
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::LocalOnly));
        assert!(!one.contains(FindingKind::CaUnused));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
