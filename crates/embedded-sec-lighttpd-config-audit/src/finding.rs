//! Results of an audit.

use core::fmt;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing.
    Info,
    /// A protection is weaker than it could be, or a detail is unclear.
    Low,
    /// A protection is missing, or the text does not mean what it seems to say.
    Medium,
    /// Something is open to everybody in reach, or the text was not judged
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

/// A line in one of the texts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// Index of the text in the slice given to [`audit`](crate::audit), from 0.
    pub file: usize,
    /// Line, counted from 1.
    pub line: u32,
}

impl fmt::Display for Place {
    /// For example `file 0, line 7`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file {}, line {}", self.file, self.line)
    }
}

macro_rules! kinds {
    ($($name:ident $code:literal $message:literal;)*) => {
        /// What was found. No variant carries text from the input.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum FindingKind {
            $(#[doc = $message] $name,)*
        }

        impl FindingKind {
            /// All kinds, in the order of the documentation.
            pub const ALL: &'static [Self] = &[$(Self::$name,)*];

            /// Returns the stable identifier of this kind.
            #[must_use]
            pub const fn code(self) -> &'static str {
                match self {
                    $(Self::$name => $code,)*
                }
            }

            /// Returns the fixed description of this kind.
            #[must_use]
            pub const fn message(self) -> &'static str {
                match self {
                    $(Self::$name => $message,)*
                }
            }
        }
    };
}

kinds! {
    NothingSupplied "LTD-NO-FILE" "no text was given, nothing was judged";
    NoSettings "LTD-FILE-EMPTY" "text has no statements";
    Utf16 "LTD-UTF16" "text is UTF-16 and was not judged";
    NulByte "LTD-NUL-BYTE" "NUL byte, lighttpd stops reading here and so does this audit";
    ByteOrderMark "LTD-BYTE-ORDER-MARK" "text starts with a byte order mark, which lighttpd does not accept";
    MisleadingCharacter "LTD-MISLEADING-CHAR" "control, invisible or text direction character";
    QuoteOpen "LTD-QUOTE-OPEN" "string is never closed, the rest of this text was not judged";
    Syntax "LTD-SYNTAX" "statement cannot be read and was not judged, lighttpd does not start";
    BlockOpen "LTD-BLOCK-OPEN" "block is never closed, or closed but never opened";
    LimitReached "LTD-LIMIT" "more conditions, settings, blocks or files than this crate follows, the rest was not judged";
    OptionUnknown "LTD-OPTION-UNKNOWN" "option is not known, lighttpd ignores it with a warning";
    OptionRemoved "LTD-OPTION-REMOVED" "option or module no longer exists since 1.4.64 or 1.4.68 and does nothing there";
    OptionNew "LTD-OPTION-VERSION" "option does not exist in every version in question, older ones ignore it";
    OptionRepeated "LTD-OPTION-REPEATED" "option is set again in the same place, lighttpd does not start";
    OptionScope "LTD-OPTION-SCOPE" "option has no effect inside this condition";
    ValueMalformed "LTD-VALUE-MALFORMED" "value has the wrong form and was not judged";
    ValueNotFollowed "LTD-VALUE-VARIABLE" "value uses a variable or joined strings and was not judged";
    ConditionNotFollowed "LTD-CONDITION" "condition is unknown or uses a variable, whom it means was not judged";
    IncludeNotSeen "LTD-INCLUDE" "more configuration is read here, its text can change every result";
    IncludeCommand "LTD-INCLUDE-SHELL" "output of a program is read as configuration, it was not judged";
    FileNotIncluded "LTD-FILE-NOT-INCLUDED" "no include names this text, it was judged after the others";
    VersionOld "LTD-VERSION-OLD" "version is older than those this crate knows well";

    ModuleMissing "LTD-MODULE-MISSING" "module of this option is not loaded in the given text, the option does nothing";
    ModuleUnknown "LTD-MODULE-UNKNOWN" "module is not known and was not judged";
    ModuleOrder "LTD-MODULE-ORDER" "module answers before mod_auth or mod_access, which do not protect it then";
    TlsModuleImplicit "LTD-TLS-MODULE" "no TLS module is loaded, lighttpd adds mod_openssl only in some versions and builds";

    ListenOutside "LTD-LISTEN-OUTSIDE" "web server answers on an outside address or on all addresses";
    AddressUnknown "LTD-ADDRESS-UNKNOWN" "web server answers on an address that the policy does not name";
    SocketNotOpened "LTD-SOCKET-CONDITION" "condition on a socket opens one only with ==, this block does not";
    SocketActivation "LTD-SOCKET-ACTIVATION" "sockets can come from systemd, they were not judged";
    PlainHttp "LTD-HTTP-PLAIN" "HTTP without TLS, everything can be read and changed on the way";
    PlainRedirect "LTD-HTTP-REDIRECT" "HTTP without TLS only leads to HTTPS";
    TlsUnclear "LTD-TLS-UNCLEAR" "whether this socket uses TLS depends on the version or on a value that was not judged";

    CertificateMissing "LTD-TLS-CERT" "TLS is on, but ssl.pemfile is missing in the given text, or in a block with TLS settings of its own";
    TlsOld "LTD-TLS-OLD" "SSL 3, TLS 1.0 or TLS 1.1 is allowed";
    TlsMinimumUnset "LTD-TLS-MINIMUM" "lowest TLS version is not set, before 1.4.56 the TLS library decides";
    TlsProtocolList "LTD-TLS-PROTOCOL-LIST" "old form of the protocol list, only OpenSSL reads it";
    WeakCiphers "LTD-TLS-CIPHERS" "weak TLS ciphers are allowed";
    TlsOptions "LTD-TLS-OPTIONS" "TLS option lowers the protection";
    TlsReplaced "LTD-TLS-REPLACED" "TLS settings here replace the outer ones, which set the lowest version or the ciphers";
    ClientCertificateOptional "LTD-CLIENT-CERT-OPTIONAL" "clients without a certificate are let in, too";
    HstsMissing "LTD-HSTS-MISSING" "Strict-Transport-Security is not set for all responses over TLS";
    HstsWeak "LTD-HSTS-SHORT" "Strict-Transport-Security has no usable max-age, or one below 365 days";
    HstsLost "LTD-HSTS-LOST" "header list here replaces the outer one, Strict-Transport-Security is missing in it";

    AuthNone "LTD-AUTH-NONE" "lighttpd itself asks nobody for a password";
    AuthRemoved "LTD-AUTH-REMOVED" "empty list switches the outer password rules off here";
    AuthReplaced "LTD-AUTH-REPLACED" "password rules here replace the outer ones, they do not add to them";
    AuthConditional "LTD-AUTH-CONDITIONAL" "password rules hold only for requests that fulfil a condition";
    ClientChosen "LTD-CLIENT-CHOSEN" "protection depends on something that the client chooses, such as the host name";
    AuthOrder "LTD-AUTH-ORDER" "an earlier path covers this one, so this rule is never used";
    AuthIncomplete "LTD-AUTH-INCOMPLETE" "password rule lacks a field or has an unknown one, lighttpd does not start";
    AuthBackendMissing "LTD-AUTH-BACKEND" "password rules, but no auth.backend in the given text";
    BasicPlain "LTD-BASIC-PLAIN" "password is sent readable, HTTP without TLS reaches this rule";
    BasicBeforeRedirect "LTD-BASIC-BEFORE-REDIRECT" "password is asked for before HTTP leads to HTTPS, so it is sent readable";
    DigestMd5 "LTD-DIGEST-MD5" "digest login uses MD5";
    AuthExtern "LTD-AUTH-EXTERN" "login comes from another module, it was not judged";
    NoAttemptLimit "LTD-AUTH-ATTEMPTS" "lighttpd does not limit the number of login attempts";
    PasswordsReadable "LTD-PASSWORDS-PLAIN" "password file holds the passwords in readable form";
    LdapPlain "LTD-LDAP-PLAIN" "passwords go to the LDAP server without TLS";
    LdapEmptyPassword "LTD-LDAP-EMPTY-PASSWORD" "empty passwords are passed to the LDAP server, some servers accept them";
    SecretInText "LTD-SECRET-IN-TEXT" "a password or secret stands in the configuration itself";
    AccessNone "LTD-ACCESS-NONE" "no url.access-deny, backup and include files can be fetched";
    AccessReplaced "LTD-ACCESS-REPLACED" "list here replaces the outer url.access-deny, which refused more";
    AllowHidesDeny "LTD-ACCESS-ALLOW" "url.access-deny is ignored where url.access-allow has entries";
    AllProxiesTrusted "LTD-FORWARD-ALL" "every client can choose the address that lighttpd takes it for";

    StatusOpen "LTD-STATUS-OPEN" "status page without a password or a limit to addresses";
    WebdavWritable "LTD-WEBDAV-WRITE" "clients can write, change and delete files over WebDAV";
    WebdavReadable "LTD-WEBDAV-READ" "clients can list and read files over WebDAV";
    UploadRuns "LTD-UPLOAD-RUNS" "files written over WebDAV can lie where programs are started from";
    DirectoryListing "LTD-DIR-LISTING" "directories without an index file are listed";
    CgiEverything "LTD-CGI-ALL" "every file counts as a program";
    CgiPrograms "LTD-CGI" "programs are started for requests, they were not judged";
    ProgramReplaceable "LTD-PROGRAM-REPLACEABLE" "program lies where every user can write, or behind a path with ..";
    CheckLocalOff "LTD-CHECK-LOCAL" "requests go to the backend although the file does not exist";
    BackendOpen "LTD-BACKEND-OPEN" "backend that lighttpd starts listens beyond this machine";
    BackendRemote "LTD-BACKEND-REMOTE" "backend is on another machine, or may be, and is reached without TLS";
    BackendSocketReplaceable "LTD-BACKEND-SOCKET" "socket of the backend lies where every user can write";
    SendfileWide "LTD-SENDFILE" "backend can have any readable file sent, no directory limits it";
    SsiPrograms "LTD-SSI-EXEC" "pages with server-side includes can start programs";
    UserDirectories "LTD-USERDIR" "files from the home directories of users are served";
    RootBroad "LTD-ROOT-BROAD" "served directory is the whole file system or a system directory";
    RootWritable "LTD-ROOT-WRITABLE" "served directory is one where every user can write";
    AliasSlash "LTD-ALIAS-SLASH" "alias without a slash for a directory with one, up to 1.4.49 this leads out of the directory";
    SecretServed "LTD-SECRET-SERVED" "key, password file, database or log lies below the served directory";
    FollowSymlink "LTD-SYMLINKS" "symbolic links are followed, also out of the served directory";

    RunsAsRoot "LTD-RUNS-AS-ROOT" "no other user is set, a server started as root keeps its rights";
    VersionShown "LTD-VERSION-SHOWN" "responses name the version of lighttpd";
    ParsingRelaxed "LTD-PARSING-RELAXED" "checks of headers, host names or methods are switched off";
    UrlNotNormalized "LTD-URL-NOT-NORMALIZED" "URLs are not brought into one form before conditions compare them";
    RequestSizeUnlimited "LTD-REQUEST-SIZE" "size of request bodies is not limited";
    DebugLog "LTD-DEBUG-LOG" "log for debugging is on, it can hold passwords and cookies";
    CoreFiles "LTD-CORE-FILES" "memory is written to a file after a crash, with keys and passwords";
}

impl fmt::Display for FindingKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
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
    /// The option it is about: a name from this crate's table, never text from
    /// the input.
    pub option: Option<&'static str>,
    /// Where. `None` for something that is missing or concerns the whole
    /// configuration. The first place if there are several.
    pub place: Option<Place>,
    /// Another line involved.
    pub related: Option<Place>,
    /// Number of places, for findings that are reported once.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            option: None,
            place: None,
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn at(mut self, place: Place) -> Self {
        self.place = Some(place);
        self
    }

    pub(crate) const fn option(mut self, option: &'static str) -> Self {
        self.option = Some(option);
        self
    }

    pub(crate) const fn related(mut self, place: Option<Place>) -> Self {
        self.related = place;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] LTD-RUNS-AS-ROOT: server.username: no other user is
    /// set, a server started as root keeps its rights`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(place) = self.place {
            write!(f, "{place}: ")?;
        }
        if let Some(option) = self.option {
            write!(f, "{option}: ")?;
        }
        f.write_str(self.kind.message())?;
        if let Some(related) = self.related {
            write!(f, " (see {related})")?;
        }
        if self.count > 1 {
            write!(f, " ({} places)", self.count)?;
        }
        Ok(())
    }
}

/// Receiver of findings.
pub(crate) trait Report {
    fn add(&mut self, finding: Finding);
}

/// First place and number of places of something that is reported once.
#[derive(Clone, Copy)]
pub(crate) struct Tally {
    first: Option<Place>,
    count: u32,
}

impl Tally {
    pub(crate) const NONE: Self = Self {
        first: None,
        count: 0,
    };

    pub(crate) const fn is_some(&self) -> bool {
        self.count > 0
    }

    pub(crate) fn add(&mut self, place: Place) {
        self.first = self.first.or(Some(place));
        self.count = self.count.saturating_add(1);
    }

    pub(crate) fn report(self, severity: Severity, kind: FindingKind, report: &mut dyn Report) {
        if let Some(place) = self.first {
            let mut finding = Finding::new(severity, kind).at(place);
            finding.count = self.count;
            report.add(finding);
        }
    }
}

/// The findings of one audit, at most `N` of them.
///
/// Findings beyond `N` are counted in [`dropped`](Self::dropped) and still
/// influence [`highest_severity`](Self::highest_severity).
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

    /// The stored findings: first those about the syntax, then modules, sockets,
    /// TLS, logins, what is served, and the server itself.
    pub fn iter(&self) -> impl Iterator<Item = &Finding> + '_ {
        self.items.iter().flatten()
    }

    /// Whether there is a finding of this kind. `None` if none is stored but some
    /// were dropped, so that it is not known.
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

    /// `true` if nothing was found, stored or dropped. See the README for what is
    /// not checked.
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

impl<const N: usize> Report for Findings<N> {
    fn add(&mut self, finding: Finding) {
        self.highest = self.highest.max(Some(finding.severity));
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = Some(finding);
            self.len += 1;
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    const PLACE: Place = Place { file: 1, line: 4 };

    #[test]
    fn messages() {
        let finding = Finding::new(Severity::Medium, FindingKind::RunsAsRoot);
        assert_eq!(
            finding.option("server.username").to_string(),
            "[medium] LTD-RUNS-AS-ROOT: server.username: \
             no other user is set, a server started as root keeps its rights"
        );
        let mut tally = Tally::NONE;
        let mut findings = Findings::<2>::new();
        tally.report(Severity::High, FindingKind::Syntax, &mut findings);
        assert!(findings.is_empty());
        tally.add(PLACE);
        tally.add(Place { file: 2, line: 1 });
        tally.report(Severity::High, FindingKind::BlockOpen, &mut findings);
        let texts: std::vec::Vec<_> = findings
            .iter()
            .map(|finding| finding.related(Some(PLACE)).to_string())
            .collect();
        assert_eq!(
            texts,
            ["[high] LTD-BLOCK-OPEN: file 1, line 4: \
              block is never closed, or closed but never opened \
              (see file 1, line 4) (2 places)"]
        );
    }

    #[test]
    fn codes_are_unique_and_well_formed() {
        for (index, kind) in FindingKind::ALL.iter().enumerate() {
            let code = kind.code();
            assert!(code.starts_with("LTD-"), "{code}");
            assert!(
                code.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-'),
                "{code}"
            );
            for other in FindingKind::ALL.iter().skip(index + 1) {
                assert_ne!(code, other.code());
            }
        }
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut findings = Findings::<1>::new();
        assert_eq!(findings.contains(FindingKind::Utf16), Some(false));
        findings.add(Finding::new(Severity::Low, FindingKind::NoSettings));
        findings.add(Finding::new(Severity::High, FindingKind::Utf16));
        assert_eq!((findings.len(), findings.dropped()), (1, 1));
        assert_eq!(findings.highest_severity(), Some(Severity::High));
        assert_eq!(findings.contains(FindingKind::NoSettings), Some(true));
        assert_eq!(findings.contains(FindingKind::Utf16), None);
    }
}
