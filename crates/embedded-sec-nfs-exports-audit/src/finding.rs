//! Results of an audit.

use core::fmt;

use crate::item::Item;

/// Receives the findings of an audit.
pub(crate) type Report<'r> = dyn FnMut(Finding) + 'r;

/// How serious a finding is, from least to most. The judgement is this crate's
/// own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, or a limit of this audit.
    Info,
    /// A little weaker than necessary, or a detail to check.
    Low,
    /// Clearly weaker than necessary, not effective as written, or not clear.
    Medium,
    /// Everybody in reach may change files, or clients get the rights of root; or a part
    /// of the input was not evaluated.
    High,
}

impl Severity {
    /// One step down.
    pub(crate) const fn lower(self) -> Self {
        match self {
            Self::High => Self::Medium,
            Self::Medium => Self::Low,
            Self::Low | Self::Info => Self::Info,
        }
    }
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

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// No file was supplied. Nothing was evaluated.
    NoFiles,
    /// More files than this crate reads. The rest was not evaluated.
    TooManyFiles,
    /// The file is longer than 1 MiB and was not evaluated.
    FileTooLong,
    /// UTF-16 or binary data. The file was not evaluated.
    Encoding,
    /// Characters that are not valid UTF-8.
    NotUtf8,
    /// The file begins with a byte order mark.
    ByteOrderMark,
    /// Control characters, invisible ones, or those that change the direction.
    MisleadingCharacter,
    /// Lines end like in Windows.
    CarriageReturn,
    /// A line of more than 4096 bytes.
    LineTooLong,
    /// The programs do not read a file with this name in this directory.
    NameNotRead,
    /// `nfs.conf`, its drop-in files and `/usr/etc` each need a certain version.
    DropIn,
    /// No share was found.
    NoShares,
    /// `nfs.conf` was not supplied, or could not be evaluated.
    NoConf,
    /// More shares or clients than this crate compares with each other.
    NotCompared,

    /// A quote without an end. The rest of the line was not evaluated.
    QuoteOpen,
    /// A quote at a place where its meaning is not documented.
    Quote,
    /// A backslash without three octal digits.
    Escape,
    /// `#` in a word or in quotes.
    Hash,
    /// A comment ends with a backslash.
    CommentContinued,
    /// A word is cut by a backslash at the end of a line.
    Continuation,
    /// A backslash at the end of the file.
    ContinuationAtEnd,
    /// A bracket without an end, or text directly behind one.
    Brackets,
    /// Blanks inside of brackets.
    BlankInBrackets,
    /// A blank between a client and its options.
    BlankBeforeBracket,
    /// A share without a client.
    ClientMissing,
    /// Options where a client is expected.
    OptionsWithoutBrackets,
    /// More than one list of default options.
    DefaultsTwice,

    /// Not an option that this crate knows.
    OptionUnknown,
    /// A value is missing, wrong, or stands where none belongs.
    OptionValue(Item),
    /// Nothing between two commas or in the brackets.
    OptionEmpty,
    /// Two options that exclude each other.
    OptionContradiction(Item),
    /// The option needs a certain version of nfs-utils.
    OptionVersion(Item),
    /// `sec=` in the default options.
    SecInDefaults,
    /// Neither `sync` nor `async`, and the version is not known.
    SyncDefault,

    /// Everybody in reach may change files.
    EveryoneWrites,
    /// Everybody in reach may read files.
    EveryoneReads,
    /// A pattern for names that fits names of any domain.
    PatternOpen,
    /// A pattern that looks like one for addresses.
    PatternAddress,
    /// A pattern for names.
    Pattern,
    /// A name instead of an address.
    ClientName,
    /// A netgroup.
    Netgroup,
    /// The old form `gss/krb5`.
    GssClient,
    /// The client was not understood.
    ClientUnclear,
    /// A very large network.
    NetworkWide,
    /// A network that does not consist of private addresses.
    NetworkPublic,
    /// The address is not the start of its network.
    HostBits,
    /// The same client twice for one directory.
    ClientTwice,
    /// An earlier, larger network or pattern on the same line comes first.
    ClientCovered,

    /// Root of the client keeps the rights of root.
    RootRights,
    /// The anonymous user or group is root, or may be.
    AnonymousRoot(Item),
    /// The client states by itself who its user is, and nothing is encrypted.
    StatedUser,
    /// The same next to Kerberos. A client can choose it.
    SecMixed,
    /// No identity at all.
    SecNone,
    /// Kerberos without encryption of the data.
    SecPartial,
    /// TLS without a certificate of the client.
    TlsAnyClient,
    /// TLS with a certificate. The client still states who its user is.
    TlsStatedUser,
    /// Requests from ports that every program can use.
    HighPorts,
    /// The server confirms before the data is safe.
    Asynchronous,
    /// Locks without a check of the user.
    OpenLocks,
    /// File systems below the directory are shared too.
    Crossmnt,
    /// Clients work with the storage directly.
    Pnfs,
    /// Clients can set labels of SELinux.
    SecurityLabel,
    /// Clients are sent to another server.
    Refer(Item),
    /// Signed handles without a key in `nfs.conf`.
    SignWithoutKey,

    /// The path does not begin with `/`.
    PathUnclear,
    /// The path has `..`.
    PathDots,
    /// The directory belongs to the system or to its users.
    PathSystem,
    /// A place for removable storage, without `mountpoint`.
    NoMountpoint,
    /// Files outside of the directory may be reachable.
    SubtreeUnchecked,
    /// The root of all shares for NFSv4.
    RootOfAll,
    /// The same directory on two lines.
    ShareTwice,
    /// The directory lies inside of another shared one, or the other way round.
    ShareNested,

    /// A line of `nfs.conf` that was not understood.
    ConfLine,
    /// A setting before the first section.
    ConfOutside,
    /// A section that this crate does not know.
    ConfSection,
    /// A name that does not belong to this section.
    ConfName,
    /// A setting without a value.
    ConfEmpty,
    /// A comment behind a value.
    ConfComment,
    /// A value that the programs do not understand.
    ConfValue(Item),
    /// The value comes from a variable.
    ConfVariable,
    /// Two values for one setting in one file.
    ConfRepeated(Item),
    /// Another file belongs to `nfs.conf`.
    Include,
    /// All paths of `exports` lie below another directory.
    Rootdir,
    /// NFS version 2.
    Version2,
    /// NFS version 3.
    Version3,
    /// NFS version 4 is off.
    Version4Off,
    /// NFS over UDP.
    Udp,
    /// NFS over RDMA.
    Rdma,
    /// The server listens on every address.
    EveryAddress,
    /// `rpc.gssd` asks DNS for the name of a server.
    GssdDns,
}

impl FindingKind {
    /// Code and message.
    const fn texts(self) -> (&'static str, &'static str) {
        match self {
            Self::NoFiles => ("NFS-NO-FILES", "no file was supplied, nothing was evaluated"),
            Self::TooManyFiles => (
                "NFS-TOO-MANY-FILES",
                "too many files, this one and the rest were not evaluated",
            ),
            Self::FileTooLong => ("NFS-FILE-TOO-LONG", "longer than 1 MiB, the file was not evaluated"),
            Self::Encoding => ("NFS-ENCODING", "UTF-16 or binary data, the file was not evaluated"),
            Self::NotUtf8 => ("NFS-NOT-UTF8", "characters that are not valid UTF-8"),
            Self::ByteOrderMark => (
                "NFS-BYTE-ORDER-MARK",
                "byte order mark, the first line may be read differently",
            ),
            Self::MisleadingCharacter => (
                "NFS-MISLEADING-CHAR",
                "control, invisible or text direction character, or a blank that is none",
            ),
            Self::CarriageReturn => (
                "NFS-CARRIAGE-RETURN",
                "line end of Windows, it may count as a part of the last word",
            ),
            Self::LineTooLong => (
                "NFS-LINE-TOO-LONG",
                "more than 4096 bytes, a program may read only a part",
            ),
            Self::NameNotRead => (
                "NFS-NAME-NOT-READ",
                "files with such a name are not read here; shares were judged all the same, settings were not",
            ),
            Self::DropIn => (
                "NFS-DROP-IN",
                "nfs.conf is read since nfs-utils 2.1.1, nfs.conf.d since 2.5.3, /usr/etc since 2.7.1; not judged if the version is older",
            ),
            Self::NoShares => ("NFS-NO-SHARES", "no share was found"),
            Self::NoConf => (
                "NFS-NO-CONF",
                "no nfs.conf was evaluated: versions, UDP, addresses and rootdir were not judged",
            ),
            Self::NotCompared => (
                "NFS-NOT-COMPARED",
                "too many shares or clients, from here on they were not compared with each other",
            ),
            Self::QuoteOpen => (
                "NFS-QUOTE-OPEN",
                "quote without an end, the rest of the line was not evaluated",
            ),
            Self::Quote => ("NFS-QUOTE", "a quote has no documented meaning at this place"),
            Self::Escape => (
                "NFS-ESCAPE",
                "backslash without three octal digits, the path may be another one",
            ),
            Self::Hash => ("NFS-HASH", "# inside of a word or quotes, it may begin a comment"),
            Self::CommentContinued => (
                "NFS-COMMENT-CONTINUED",
                "the comment ends with a backslash, the next line may belong to it",
            ),
            Self::Continuation => (
                "NFS-CONTINUATION",
                "word at the end of a continued line without a blank, it may be joined with the next one",
            ),
            Self::ContinuationAtEnd => ("NFS-CONTINUATION-END", "backslash at the end of the file"),
            Self::Brackets => (
                "NFS-BRACKETS",
                "bracket without an end or with text directly behind it, the line may be refused",
            ),
            Self::BlankInBrackets => (
                "NFS-BLANK-IN-BRACKETS",
                "blank or line end inside of brackets, a part may be read as another client",
            ),
            Self::BlankBeforeBracket => (
                "NFS-BLANK-BEFORE-BRACKET",
                "a blank stands before the bracket: its options are for everybody, the client has only the defaults",
            ),
            Self::ClientMissing => (
                "NFS-CLIENT-MISSING",
                "no client is named, judged as if for everybody",
            ),
            Self::OptionsWithoutBrackets => (
                "NFS-OPTIONS-NO-BRACKETS",
                "looks like options, but is read as the name of a client",
            ),
            Self::DefaultsTwice => (
                "NFS-DEFAULTS-TWICE",
                "second list of default options, judged as if added to the first",
            ),
            Self::OptionUnknown => ("NFS-OPTION-UNKNOWN", "unknown option, the line may be refused"),
            Self::OptionValue(_) => (
                "NFS-OPTION-VALUE",
                "value is missing, wrong or not allowed; it does not count as protection",
            ),
            Self::OptionEmpty => ("NFS-OPTION-EMPTY", "empty place in a list of options"),
            Self::OptionContradiction(_) => (
                "NFS-OPTION-CONTRADICTION",
                "contradicts another option for the same client, judged with the weaker one",
            ),
            Self::OptionVersion(_) => (
                "NFS-OPTION-VERSION",
                "the version of nfs-utils is too old for this option or not known, it does not count as protection",
            ),
            Self::SecInDefaults => (
                "NFS-SEC-IN-DEFAULTS",
                "sec in the default options; some versions then ignore options of the clients such as ro and rw",
            ),
            Self::SyncDefault => (
                "NFS-SYNC-DEFAULT",
                "neither sync nor async; async was the default up to nfs-utils 1.0.0",
            ),
            Self::EveryoneWrites => (
                "NFS-EVERYONE-WRITE",
                "everybody who reaches the server may change files",
            ),
            Self::EveryoneReads => (
                "NFS-EVERYONE-READ",
                "everybody who reaches the server may read files",
            ),
            Self::PatternOpen => (
                "NFS-PATTERN-OPEN",
                "the pattern fits names of any domain, so whoever chooses the name of an address gets in",
            ),
            Self::PatternAddress => (
                "NFS-PATTERN-ADDRESS",
                "patterns are for names and hardly work for addresses, write a network",
            ),
            Self::Pattern => (
                "NFS-PATTERN",
                "pattern for names, also of subdomains; DNS decides who gets in",
            ),
            Self::ClientName => ("NFS-CLIENT-NAME", "a name; DNS decides who gets in"),
            Self::Netgroup => (
                "NFS-NETGROUP",
                "netgroup; its members stand elsewhere and were not judged",
            ),
            Self::GssClient => ("NFS-GSS-CLIENT", "old form for Kerberos, for every address; use sec"),
            Self::ClientUnclear => (
                "NFS-CLIENT-UNCLEAR",
                "the client was not understood, it may be a large network or everybody",
            ),
            Self::NetworkWide => ("NFS-NETWORK-WIDE", "very large network"),
            Self::NetworkPublic => ("NFS-NETWORK-PUBLIC", "network of public addresses"),
            Self::HostBits => (
                "NFS-HOST-BITS",
                "the address is not the start of its network, the length may be a mistake",
            ),
            Self::ClientTwice => (
                "NFS-CLIENT-TWICE",
                "the same client was named before for this directory",
            ),
            Self::ClientCovered => (
                "NFS-CLIENT-COVERED",
                "an earlier network or pattern on this line includes this one and wins, these options have no effect",
            ),
            Self::RootRights => ("NFS-ROOT", "root of a client has the rights of root here"),
            Self::AnonymousRoot(_) => (
                "NFS-ANONYMOUS-ROOT",
                "root squashing leads, or may lead, to root or its group, it then protects nothing",
            ),
            Self::StatedUser => (
                "NFS-SEC-SYS",
                "the client itself states who its user is, and nothing is encrypted",
            ),
            Self::SecMixed => (
                "NFS-SEC-MIXED",
                "a weak flavour next to Kerberos, a client can choose the weak one",
            ),
            Self::SecNone => ("NFS-SEC-NONE", "requests without any identity are accepted"),
            Self::SecPartial => (
                "NFS-SEC-KRB5",
                "Kerberos without encryption of the data, only krb5p has it",
            ),
            Self::TlsAnyClient => (
                "NFS-TLS-ANY-CLIENT",
                "TLS without a certificate of the client, which still states who its user is",
            ),
            Self::TlsStatedUser => (
                "NFS-TLS-STATED-USER",
                "the certificate proves the client, which still states who its user is",
            ),
            Self::HighPorts => (
                "NFS-INSECURE",
                "accepts ports from 1024 on, which every program of a client can use",
            ),
            Self::Asynchronous => ("NFS-ASYNC", "a crash of the server can lose or damage data"),
            Self::OpenLocks => ("NFS-LOCKS", "locks are given without a check of the user"),
            Self::Crossmnt => (
                "NFS-CROSSMNT",
                "everything mounted below is shared too, also what is mounted later",
            ),
            Self::Pnfs => ("NFS-PNFS", "clients may work with the storage directly"),
            Self::SecurityLabel => ("NFS-SECURITY-LABEL", "clients can set security labels of files"),
            Self::Refer(_) => ("NFS-REFER", "sends clients to other servers, which were not judged"),
            Self::SignWithoutKey => (
                "NFS-SIGN-NO-KEY",
                "sign_fh needs a key, but nfs.conf names none",
            ),
            Self::PathUnclear => ("NFS-PATH-UNCLEAR", "the path does not begin with /"),
            Self::PathDots => (
                "NFS-PATH-DOTS",
                "the path has .. and can mean another directory, it was not compared",
            ),
            Self::PathSystem => (
                "NFS-PATH-SYSTEM",
                "shares files of the system, keys, programs or data of users",
            ),
            Self::NoMountpoint => (
                "NFS-NO-MOUNTPOINT",
                "without mountpoint, the directory below is shared if the storage is not mounted",
            ),
            Self::SubtreeUnchecked => (
                "NFS-SUBTREE",
                "if this is not the root of a file system, clients may reach its other files; check this on the device",
            ),
            Self::RootOfAll => ("NFS-ROOT-OF-ALL", "root of all shares for NFSv4"),
            Self::ShareTwice => (
                "NFS-SHARE-TWICE",
                "the same directory was named before, read both lines together",
            ),
            Self::ShareNested => (
                "NFS-SHARE-NESTED",
                "one of two shares lies inside of the other; in one file system, the weaker rights can count for both",
            ),
            Self::ConfLine => (
                "NFS-CONF-LINE",
                "neither a section nor a setting, or a value that is not clear",
            ),
            Self::ConfOutside => ("NFS-CONF-OUTSIDE", "setting before the first section, not judged"),
            Self::ConfSection => (
                "NFS-CONF-SECTION",
                "section is unknown or not written cleanly; settings of an unknown one were not judged",
            ),
            Self::ConfName => (
                "NFS-CONF-NAME",
                "unknown name in this section, probably without effect",
            ),
            Self::ConfEmpty => ("NFS-CONF-EMPTY", "no value, the setting is ignored"),
            Self::ConfComment => (
                "NFS-CONF-COMMENT",
                "comment behind a value, an old version may read it as a part of the value",
            ),
            Self::ConfValue(_) => ("NFS-CONF-VALUE", "not a valid value, judged as the weaker one"),
            Self::ConfVariable => (
                "NFS-CONF-VARIABLE",
                "the value comes from a variable, judged as the weaker one",
            ),
            Self::ConfRepeated(_) => (
                "NFS-CONF-REPEATED",
                "another value for the same setting in this file, judged with the last one",
            ),
            Self::Include => (
                "NFS-INCLUDE",
                "names another file, which can change every setting; supply it as well",
            ),
            Self::Rootdir => (
                "NFS-ROOTDIR",
                "is put in front of all paths of exports, but only since nfs-utils 2.4.1; paths were judged for the stated version",
            ),
            Self::Version2 => ("NFS-VERSION-2", "NFS version 2 may be offered, it is obsolete"),
            Self::Version3 => (
                "NFS-VERSION-3",
                "NFS version 3 may be offered; it needs more open services and shows its shares to everybody",
            ),
            Self::Version4Off => (
                "NFS-NO-VERSION-4",
                "vers4 is off; nfs-utils 2.8.1 and 2.8.2 may then turn off 4.1 and 4.2 as well, so that only older ones remain",
            ),
            Self::Udp => ("NFS-UDP", "UDP may be offered, TLS does not work with it"),
            Self::Rdma => ("NFS-RDMA", "RDMA is offered, a second way in with a port of its own"),
            Self::EveryAddress => ("NFS-EVERY-ADDRESS", "the server listens on every address"),
            Self::GssdDns => (
                "NFS-GSSD-DNS",
                "rpc.gssd asks DNS for the name of a server, which weakens Kerberos",
            ),
        }
    }

    /// Stable code, for example `NFS-ROOT`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.texts().0
    }

    /// The option or setting that the finding is about, for the kinds that name one.
    #[must_use]
    pub const fn item(self) -> Option<Item> {
        match self {
            Self::OptionValue(item)
            | Self::OptionContradiction(item)
            | Self::OptionVersion(item)
            | Self::AnonymousRoot(item)
            | Self::Refer(item)
            | Self::ConfValue(item)
            | Self::ConfRepeated(item) => Some(item),
            _ => None,
        }
    }
}

impl fmt::Display for FindingKind {
    /// The message, behind the name of the item if there is one.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(item) = self.item() {
            write!(f, "{}: ", item.name())?;
        }
        f.write_str(self.texts().1)
    }
}

/// A place in the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Place {
    /// Index of the file in the slice that the caller supplied, from 0.
    pub file: usize,
    /// Line, from 1. `None` if the finding is about the whole file.
    pub line: Option<u32>,
}

impl Place {
    /// Line 0 stands for the whole file.
    pub(crate) const fn new(file: usize, line: u32) -> Self {
        Self {
            file,
            line: if line == 0 { None } else { Some(line) },
        }
    }
}

impl fmt::Display for Place {
    /// For example `file 0, line 7`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "file {}", self.file)?;
        if let Some(line) = self.line {
            write!(f, ", line {line}")?;
        }
        Ok(())
    }
}

/// One finding. Contains no text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Finding {
    /// How serious it is.
    pub severity: Severity,
    /// What it is.
    pub kind: FindingKind,
    /// Where it is. `None` if it is about the configuration as a whole, for example
    /// about something that is missing.
    pub place: Option<Place>,
    /// Another place that belongs to it, for example the other one of two shares.
    pub related: Option<Place>,
    /// How often it occurs, if only the first place is reported.
    pub count: u32,
}

impl Finding {
    pub(crate) const fn new(severity: Severity, kind: FindingKind) -> Self {
        Self {
            severity,
            kind,
            place: None,
            related: None,
            count: 1,
        }
    }

    pub(crate) const fn at(mut self, place: Place) -> Self {
        self.place = Some(place);
        self
    }

    pub(crate) const fn related_to(mut self, place: Place) -> Self {
        self.related = Some(place);
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[low] NFS-CLIENT-NAME: file 0, line 3: a name; DNS decides who gets
    /// in`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}: ", self.severity, self.kind.code())?;
        if let Some(place) = self.place {
            write!(f, "{place}: ")?;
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
/// influence [`highest_severity`](Self::highest_severity). First come those about
/// files, characters and `nfs.conf`, then those about shares in the order of the
/// lines, and last the comparisons of shares and clients.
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

    /// `true` if a finding of this kind is stored. Look at
    /// [`dropped`](Self::dropped) as well.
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
        assert_eq!(
            Finding::new(Severity::Medium, FindingKind::ShareTwice)
                .at(Place::new(1, 9))
                .related_to(Place::new(0, 4))
                .to_string(),
            "[medium] NFS-SHARE-TWICE: file 1, line 9: the same directory was named before, \
             read both lines together (see file 0, line 4)"
        );
        let value = FindingKind::OptionValue(Item::Anonuid);
        assert_eq!(value.item(), Some(Item::Anonuid));
        assert_eq!(
            Finding::new(Severity::Medium, value).to_string(),
            "[medium] NFS-OPTION-VALUE: anonuid: value is missing, wrong or not allowed; \
             it does not count as protection"
        );
        assert_eq!(
            Finding::new(Severity::Low, FindingKind::NotUtf8)
                .at(Place::new(2, 0))
                .counted(3)
                .to_string(),
            "[low] NFS-NOT-UTF8: file 2: characters that are not valid UTF-8 (3 places)"
        );
    }

    #[test]
    fn severities() {
        assert!(Severity::Info < Severity::Low && Severity::Medium < Severity::High);
        assert_eq!(Severity::High.lower(), Severity::Medium);
        assert_eq!(Severity::Medium.lower(), Severity::Low);
        assert_eq!(Severity::Low.lower(), Severity::Info);
        assert_eq!(Severity::Info.lower(), Severity::Info);
    }

    #[test]
    fn a_full_list_counts_and_remembers_the_severity() {
        let mut none = Findings::<0>::new();
        assert!(none.is_empty());
        none.push(Finding::new(Severity::High, FindingKind::NoFiles));
        assert!(!none.is_empty());
        assert_eq!((none.len(), none.dropped()), (0, 1));
        assert_eq!(none.highest_severity(), Some(Severity::High));

        let mut one = Findings::<1>::new();
        one.push(Finding::new(Severity::Info, FindingKind::NoConf));
        one.push(Finding::new(Severity::Low, FindingKind::Udp));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::NoConf));
        assert!(!one.contains(FindingKind::Udp));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
