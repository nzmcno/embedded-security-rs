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
    /// Unusual or a little weaker than necessary; check that it is intended.
    Low,
    /// Clearly weaker than necessary, not effective as written, or unknown.
    Medium,
    /// Every local user, or somebody in the network, may be able to misuse the bus;
    /// or a part of the input was not evaluated.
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

/// What was found. No variant carries text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FindingKind {
    /// No file was supplied. Nothing was evaluated.
    NoFiles,
    /// More files than this crate reads. The rest was not evaluated.
    TooManyFiles,
    /// No file has the settings of the bus itself, such as `listen` or `user`.
    MainFileMissing,
    /// The name does not end with `.conf`.
    NameNotRead,
    /// UTF-16, binary data or invalid UTF-8. The file was not evaluated.
    Encoding,
    /// The file says that it has another encoding than UTF-8.
    EncodingDeclared,
    /// Control characters, invisible ones, or those that change the direction.
    MisleadingCharacter,
    /// No valid XML. What follows was not evaluated.
    Syntax,
    /// A reference such as `&name;` that XML does not define.
    EntityUnknown,
    /// The `DOCTYPE` has declarations of its own. They were not evaluated.
    Declarations,
    /// The outermost element is not `busconfig`. The file was not evaluated.
    NotBusConfig,
    /// More levels inside of each other than this crate follows.
    TooDeep,
    /// Not an element that this crate knows. Not evaluated.
    ElementUnknown,
    /// The element has no meaning at this place. Not evaluated.
    ElementMisplaced(Item),
    /// Not an attribute that this crate knows.
    AttributeUnknown,
    /// The attribute has no meaning in this element, or not next to the others. The
    /// rest is judged without it.
    AttributeMisplaced(Item),
    /// Text where only elements belong.
    StrayText,
    /// The value is not one that the bus understands, or it is too long to judge.
    ValueInvalid(Item),
    /// A comment has rules or settings that would protect the bus.
    ProtectionInComment,
    /// Something looks like a password, key or token.
    SecretInText,

    /// Another file belongs to the configuration and was not supplied.
    IncludeNotSupplied(Item),
    /// Rules stand behind an include. Their order was not evaluated.
    RulesAfterInclude,
    /// Every user can create files at this place.
    PathTemporary(Item),
    /// `<type>` differs from the kind of bus that the caller stated.
    TypeDiffers,
    /// The system bus keeps the rights of root.
    BusAsRoot,
    /// Programs on other machines may reach the bus.
    ListenRemote,
    /// TCP on the machine itself.
    ListenLoopback,
    /// A socket without a path has no file permissions.
    ListenAbstract,
    /// The address was not understood.
    ListenUnclear,
    /// Clients that do not say who they are are accepted.
    Anonymous,
    /// Half of the settings for anonymous clients. Without effect alone.
    AnonymousPartial,
    /// `DBUS_COOKIE_SHA1`.
    AuthCookie,
    /// Not a mechanism that this crate knows.
    AuthUnknown,
    /// Every mechanism is allowed.
    AuthMissing,
    /// No limit is set.
    LimitsDefault,
    /// The limit is so high that it hardly protects.
    LimitHigh(Item),
    /// One user can take all connections.
    LimitOneUser,
    /// AppArmor is not used for messages.
    ApparmorDisabled,

    /// It is not clear for whom the rules are. They are judged as if for everybody.
    PolicyUnclear,
    /// `at_console`.
    AtConsole,
    /// A rule without attributes.
    RuleEmpty,
    /// Attributes that cannot stand together, or not in this policy. Not evaluated.
    RuleConflict,
    /// `send_member` or `receive_member` without an interface or path.
    MemberAlone,
    /// `send_destination_prefix` is not understood by every bus.
    PrefixNotPortable,
    /// Any name may be owned.
    OwnAny,
    /// Everybody may own the name, and so take the place of the service.
    OwnByAll,
    /// The prefix covers names of many services.
    OwnPrefixBroad,
    /// Method calls to every service are allowed.
    SendAnywhere,
    /// The rule holds for every service with this interface or path.
    SendWithoutDestination,
    /// The prefix covers many services.
    SendPrefixBroad,
    /// Everybody may call everything that the service offers.
    WholeService,
    /// Messages for others can be read.
    Eavesdrop,
    /// Replies are passed that nobody asked for.
    UnrequestedReply,
    /// Other users may connect to a session bus.
    OthersConnect,
    /// Every program on a session bus may do everything.
    SessionOpen,
    /// A deny without a destination holds for every service.
    DenyWithoutDestination,
    /// A message may leave out the interface that the deny names.
    DenyByInterface,
    /// A later rule allows again what this one forbids.
    DenyLifted,
    /// The result depends on the order in which files of a directory are read.
    DenyOrder,
    /// More denies than this crate compares with the allows.
    DeniesNotCompared,
}

impl FindingKind {
    /// Code and message.
    const fn texts(self) -> (&'static str, &'static str) {
        match self {
            Self::NoFiles => ("DBP-NO-FILES", "no file was supplied, nothing was evaluated"),
            Self::TooManyFiles => (
                "DBP-TOO-MANY-FILES",
                "too many files, this one and the rest were not evaluated",
            ),
            Self::MainFileMissing => (
                "DBP-NO-MAIN-FILE",
                "no file has the settings of the bus itself, they were not judged",
            ),
            Self::NameNotRead => (
                "DBP-NAME-NOT-READ",
                "the bus reads only *.conf from a directory, this file may have no effect",
            ),
            Self::Encoding => ("DBP-ENCODING", "not UTF-8, the file was not evaluated"),
            Self::EncodingDeclared => (
                "DBP-ENCODING-DECLARED",
                "declares another encoding, the bus may read other characters",
            ),
            Self::MisleadingCharacter => (
                "DBP-MISLEADING-CHAR",
                "control, invisible or text direction character",
            ),
            Self::Syntax => (
                "DBP-SYNTAX",
                "no valid XML, the bus refuses the file; the rest was not evaluated",
            ),
            Self::EntityUnknown => (
                "DBP-ENTITY",
                "unknown entity, the bus may read another text",
            ),
            Self::Declarations => (
                "DBP-DECLARATIONS",
                "the DOCTYPE has declarations, which can change what follows",
            ),
            Self::NotBusConfig => (
                "DBP-NOT-BUSCONFIG",
                "the outermost element is not busconfig, the file was not evaluated",
            ),
            Self::TooDeep => ("DBP-TOO-DEEP", "too many levels, tags below were not compared"),
            Self::ElementUnknown => (
                "DBP-ELEMENT-UNKNOWN",
                "unknown element, not evaluated with all that is in it",
            ),
            Self::ElementMisplaced(_) => (
                "DBP-ELEMENT-MISPLACED",
                "has no meaning at this place, not evaluated with all that is in it",
            ),
            Self::AttributeUnknown => (
                "DBP-ATTRIBUTE-UNKNOWN",
                "unknown attribute; a bus may ignore it and apply the rest of the rule",
            ),
            Self::AttributeMisplaced(_) => (
                "DBP-ATTRIBUTE-MISPLACED",
                "has no meaning at this place, the rest is judged without it",
            ),
            Self::StrayText => ("DBP-STRAY-TEXT", "text where only elements belong"),
            Self::ValueInvalid(_) => (
                "DBP-VALUE",
                "value is not valid, or too long to judge; the rule or setting may do something else",
            ),
            Self::ProtectionInComment => (
                "DBP-COMMENT",
                "a comment has a deny, auth, limit or user; it has no effect",
            ),
            Self::SecretInText => (
                "DBP-SECRET",
                "looks like a password, key or token; every user can usually read this file",
            ),
            Self::IncludeNotSupplied(_) => (
                "DBP-INCLUDE",
                "names files that were not supplied; they can change every result",
            ),
            Self::RulesAfterInclude => (
                "DBP-ORDER",
                "rules behind an include; how they and the included rules change each other was not evaluated",
            ),
            Self::PathTemporary(_) => (
                "DBP-PATH-TEMPORARY",
                "every user can create files at this place",
            ),
            Self::TypeDiffers => (
                "DBP-TYPE",
                "the file is for another kind of bus than the one that was stated",
            ),
            Self::BusAsRoot => (
                "DBP-BUS-AS-ROOT",
                "no other user is set, the bus keeps the rights with which it is started",
            ),
            Self::ListenRemote => (
                "DBP-LISTEN-REMOTE",
                "TCP that other machines may reach, without encryption",
            ),
            Self::ListenLoopback => (
                "DBP-LISTEN-LOOPBACK",
                "TCP on this machine, the bus cannot see which user connects",
            ),
            Self::ListenAbstract => (
                "DBP-LISTEN-ABSTRACT",
                "socket without a path, or perhaps without one: no file permissions, reachable from containers",
            ),
            Self::ListenUnclear => ("DBP-LISTEN-UNCLEAR", "address was not understood"),
            Self::Anonymous => (
                "DBP-ANONYMOUS",
                "clients are accepted without proof of who they are",
            ),
            Self::AnonymousPartial => (
                "DBP-ANONYMOUS-PARTIAL",
                "one of two settings for anonymous clients, the other one would open the bus",
            ),
            Self::AuthCookie => (
                "DBP-AUTH-COOKIE",
                "DBUS_COOKIE_SHA1 is not recommended, use EXTERNAL",
            ),
            Self::AuthUnknown => ("DBP-AUTH-UNKNOWN", "unknown mechanism"),
            Self::AuthMissing => (
                "DBP-AUTH-MISSING",
                "no auth, every known mechanism is allowed; name EXTERNAL",
            ),
            Self::LimitsDefault => ("DBP-LIMITS-DEFAULT", "no limit, the built-in ones apply"),
            Self::LimitHigh(_) => ("DBP-LIMIT-HIGH", "very high, hardly protects"),
            Self::LimitOneUser => (
                "DBP-LIMIT-ONE-USER",
                "one user can take all connections of the bus",
            ),
            Self::ApparmorDisabled => (
                "DBP-APPARMOR-DISABLED",
                "AppArmor does not check messages",
            ),
            Self::PolicyUnclear => (
                "DBP-POLICY-UNCLEAR",
                "not clear for whom these rules are, judged as if for everybody",
            ),
            Self::AtConsole => (
                "DBP-AT-CONSOLE",
                "at_console depends on the system, and dbus-broker takes most users for local ones",
            ),
            Self::RuleEmpty => (
                "DBP-RULE-EMPTY",
                "says nothing about messages, names or users",
            ),
            Self::RuleConflict => (
                "DBP-RULE-CONFLICT",
                "attributes that cannot stand together or not in this policy, not evaluated",
            ),
            Self::MemberAlone => (
                "DBP-MEMBER-ALONE",
                "member without interface or path, dbus-daemon may refuse the file",
            ),
            Self::PrefixNotPortable => (
                "DBP-PREFIX",
                "send_destination_prefix is not known before dbus 1.14, and ignored by dbus-broker up to 37",
            ),
            Self::OwnAny => ("DBP-OWN-ANY", "may take any free name, and so act as any service"),
            Self::OwnByAll => (
                "DBP-OWN-BY-ALL",
                "every user may take this name, and so act as the service",
            ),
            Self::OwnPrefixBroad => (
                "DBP-OWN-PREFIX",
                "the prefix has less than three parts and covers names of other services",
            ),
            Self::SendAnywhere => ("DBP-SEND-ANYWHERE", "may call every method of every service"),
            Self::SendWithoutDestination => (
                "DBP-SEND-NO-DESTINATION",
                "no destination, holds for every service on the bus",
            ),
            Self::SendPrefixBroad => (
                "DBP-SEND-PREFIX",
                "the prefix has less than three parts and covers other services",
            ),
            Self::WholeService => (
                "DBP-WHOLE-SERVICE",
                "every user may call all methods; the service itself has to check who calls",
            ),
            Self::Eavesdrop => (
                "DBP-EAVESDROP",
                "messages that are for others can be read",
            ),
            Self::UnrequestedReply => (
                "DBP-UNREQUESTED-REPLY",
                "replies that nobody asked for are passed",
            ),
            Self::OthersConnect => (
                "DBP-SESSION-USERS",
                "other users may connect to a bus whose programs trust each other",
            ),
            Self::SessionOpen => (
                "DBP-SESSION-OPEN",
                "every program on this bus may do what this rule allows; usual, but no boundary",
            ),
            Self::DenyWithoutDestination => (
                "DBP-DENY-NO-DESTINATION",
                "deny without a destination holds for every service, also for messages that leave the field out",
            ),
            Self::DenyByInterface => (
                "DBP-DENY-INTERFACE",
                "a call may leave out the interface, dbus-broker then does not apply this deny",
            ),
            Self::DenyLifted => ("DBP-DENY-LIFTED", "allows again what an earlier deny forbids"),
            Self::DenyOrder => (
                "DBP-DENY-ORDER",
                "a deny in another file wins only if that file is read later",
            ),
            Self::DeniesNotCompared => (
                "DBP-DENIES-NOT-COMPARED",
                "this deny was not compared with the allows: too many of them, or too many attributes",
            ),
        }
    }

    /// Stable code, for example `DBP-OWN-ANY`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.texts().0
    }

    /// The element, attribute or limit that the finding is about, for the kinds that
    /// name one.
    #[must_use]
    pub const fn item(self) -> Option<Item> {
        match self {
            Self::ElementMisplaced(item)
            | Self::AttributeMisplaced(item)
            | Self::ValueInvalid(item)
            | Self::IncludeNotSupplied(item)
            | Self::PathTemporary(item)
            | Self::LimitHigh(item) => Some(item),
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
    /// Another place that belongs to it, for example the deny that is lifted.
    pub related: Option<Place>,
    /// How often it occurs in the file, if only the first place is reported.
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

    pub(crate) const fn related_to(mut self, place: Option<Place>) -> Self {
        self.related = place;
        self
    }

    pub(crate) const fn counted(mut self, count: u32) -> Self {
        self.count = count;
        self
    }
}

impl fmt::Display for Finding {
    /// For example `[medium] DBP-DENY-LIFTED: file 1, line 9: allows again what an
    /// earlier deny forbids (see file 1, line 4)`.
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
/// influence [`highest_severity`](Self::highest_severity). The order is that of the
/// files; what concerns the configuration as a whole comes last.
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
            Finding::new(Severity::Medium, FindingKind::DenyLifted)
                .at(Place::new(1, 9))
                .related_to(Some(Place::new(0, 4)))
                .to_string(),
            "[medium] DBP-DENY-LIFTED: file 1, line 9: \
             allows again what an earlier deny forbids (see file 0, line 4)"
        );
        let high = FindingKind::LimitHigh(Item::MaxMessageSize);
        assert_eq!(high.item(), Some(Item::MaxMessageSize));
        assert_eq!(
            Finding::new(Severity::Low, high).to_string(),
            "[low] DBP-LIMIT-HIGH: max_message_size: very high, hardly protects"
        );
        assert_eq!(
            Finding::new(Severity::Medium, FindingKind::StrayText)
                .at(Place::new(2, 0))
                .counted(3)
                .to_string(),
            "[medium] DBP-STRAY-TEXT: file 2: text where only elements belong (3 places)"
        );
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
        one.push(Finding::new(Severity::Info, FindingKind::LimitsDefault));
        one.push(Finding::new(Severity::Low, FindingKind::AuthMissing));
        assert_eq!((one.len(), one.dropped()), (1, 1));
        assert!(one.contains(FindingKind::LimitsDefault));
        assert!(!one.contains(FindingKind::AuthMissing));
        assert_eq!(one.highest_severity(), Some(Severity::Low));
    }
}
