//! The lines of the access control, brought into one form.
//!
//! snmpd turns a short line such as `rouser` into `group`, `access` and `view`
//! entries. [`parse`] does the same.

use core::net::{Ipv4Addr, Ipv6Addr};

use crate::keyword::{vacm, Family, Vacm};
use crate::text::{Content, Fields, Lines, Section, Short, Word, Words};

/// Longest name of a security name, group or view.
const NAME_LEN: usize = 32;
/// Longest community that every version of a line accepts.
const COMMUNITY_LEN: usize = 254;
/// Most bytes of a view mask.
const MASK_LEN: usize = 34;

/// Security levels, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Level {
    NoAuth,
    Auth,
    Priv,
}

impl Level {
    pub fn read(word: &Word<'_>) -> Option<Self> {
        const NAMES: [(&str, Level); 6] = [
            ("noauth", Level::NoAuth),
            ("noauthnopriv", Level::NoAuth),
            ("auth", Level::Auth),
            ("authnopriv", Level::Auth),
            ("priv", Level::Priv),
            ("authpriv", Level::Priv),
        ];
        NAMES
            .iter()
            .find(|(name, _)| word.is_ignoring_case(name))
            .map(|(_, level)| *level)
    }
}

/// Security models.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Model {
    Any,
    V1,
    V2c,
    /// `usm`, the users of SNMPv3.
    User,
    /// `tsm` (TLS, SSH) and `ksm` (Kerberos).
    Other,
}

impl Model {
    fn read(word: &Word<'_>) -> Option<Self> {
        // The first three in any letter case, the others exactly.
        if word.is_ignoring_case("any") {
            Some(Self::Any)
        } else if word.is_ignoring_case("v1") {
            Some(Self::V1)
        } else if word.is_ignoring_case("v2c") {
            Some(Self::V2c)
        } else if word.is("usm") {
            Some(Self::User)
        } else if word.is("tsm") || word.is("ksm") {
            Some(Self::Other)
        } else {
            None
        }
    }

    pub const fn is_for_communities(self) -> bool {
        matches!(self, Self::Any | Self::V1 | Self::V2c)
    }

    pub const fn is_for_users(self) -> bool {
        matches!(self, Self::Any | Self::User | Self::Other)
    }

    /// `true` if one message can fit both.
    pub fn fits(self, other: Self) -> bool {
        self == Self::Any || other == Self::Any || self == other
    }
}

/// The name of a group.
#[derive(Clone, Copy)]
pub(crate) enum Group<'a> {
    Named(Word<'a>),
    /// The group that snmpd makes for this user name.
    OfUser(Word<'a>),
    /// The group of one community line. Nothing else refers to it.
    Internal,
}

impl<'a> Group<'a> {
    fn bytes(self) -> impl Iterator<Item = u8> + 'a {
        let (prefix, word, len) = match self {
            Self::Named(word) => ("", Some(word), usize::MAX),
            Self::OfUser(word) => ("grp", Some(word), 28),
            Self::Internal => ("", None, 0),
        };
        let is_changed = matches!(self, Self::OfUser(_));
        let name = word.into_iter().flat_map(|word| word.bytes()).take(len);
        prefix.bytes().chain(name.map(move |byte| {
            if is_changed && !byte.is_ascii_alphanumeric() {
                b'_'
            } else {
                byte
            }
        }))
    }

    pub fn same_as(self, other: Group<'_>) -> bool {
        !matches!(self, Self::Internal)
            && !matches!(other, Group::Internal)
            && self.bytes().eq(other.bytes())
    }
}

/// How much of the tree is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Extent {
    Nothing,
    Part,
    Whole,
}

/// The view that a line opens.
#[derive(Clone, Copy)]
pub(crate) enum ViewRef<'a> {
    /// Made from an OID in the line, or the whole tree.
    Own(Extent),
    Named(Word<'a>),
}

/// Senders of a community, from the most harmless to the least.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Source {
    /// snmpd refuses the source.
    Refused,
    /// An IPv4 address in a line for IPv6. snmpd skips it without a message.
    OtherFamily,
    /// `!`: matching senders get no access.
    Denied,
    /// `0.0.0.0` or `::` without a mask.
    Nobody,
    /// This device only.
    Local,
    Network,
    /// A name that snmpd resolves when it starts.
    HostName,
    /// All addresses, or a very large part of them.
    Everyone,
}

/// A community and who may use it.
#[derive(Clone, Copy)]
pub(crate) struct Community<'a> {
    pub word: Word<'a>,
    pub source: Source,
    /// Each family has its own list of communities.
    pub family: Family,
    /// `None` if the line brings its own access.
    pub security_name: Option<Word<'a>>,
}

/// A user or security name in a group.
#[derive(Clone, Copy)]
pub(crate) struct Member<'a> {
    pub name: Word<'a>,
    pub model: Model,
    pub group: Group<'a>,
}

/// What a group may do.
#[derive(Clone, Copy)]
pub(crate) struct Grant<'a> {
    pub group: Group<'a>,
    pub model: Model,
    /// The least level that a message needs.
    pub level: Level,
    pub read: Option<ViewRef<'a>>,
    pub write: Option<ViewRef<'a>>,
}

/// A line of a view.
#[derive(Clone, Copy)]
pub(crate) struct View<'a> {
    pub name: Word<'a>,
    pub is_included: bool,
    pub extent: Extent,
    /// The mask leaves out some numbers of the OID.
    pub has_wildcard: bool,
}

/// What one line contributes.
#[derive(Clone, Copy, Default)]
pub(crate) struct Entry<'a> {
    pub community: Option<Community<'a>>,
    pub member: Option<Member<'a>>,
    pub grant: Option<Grant<'a>>,
    pub view: Option<View<'a>>,
    /// Something in the line is read in a way that is not followed here.
    pub is_unclear: bool,
}

/// All entries of a text with their lines.
pub(crate) fn entries(text: &[u8]) -> impl Iterator<Item = (u32, Entry<'_>)> {
    Lines::new(text).filter_map(|line| match line.content {
        Content::Setting(setting) if setting.section == Section::Agent => {
            Some((line.number, parse(vacm(&setting.keyword)?, setting.rest)?))
        }
        _ => None,
    })
}

/// Reads what follows a keyword. `None` if snmpd refuses the line.
pub(crate) fn parse(keyword: Vacm, rest: &[u8]) -> Option<Entry<'_>> {
    if rest.is_empty() {
        return None;
    }
    let mut words = Words::new(rest);
    match keyword {
        Vacm::Community { family, writes } => {
            let rights = Rights {
                read: true,
                write: writes,
                has_unknown: false,
            };
            community_line(words, family, rights)
        }
        Vacm::AuthCommunity => {
            let rights = Rights::read(&mut words)?;
            community_line(words, Family::All, rights)
        }
        Vacm::Com2sec(family) => com2sec(words, family),
        Vacm::Group => group(words),
        Vacm::Access => access(rest),
        Vacm::SetAccess => set_access(rest),
        Vacm::AuthAccess => auth_access(words),
        Vacm::User { writes } => {
            let rights = Rights {
                read: true,
                write: writes,
                has_unknown: false,
            };
            user_line(words, rights, false)
        }
        Vacm::AuthUser => {
            let rights = Rights::read(&mut words)?;
            user_line(words, rights, false)
        }
        Vacm::AuthGroup => {
            let rights = Rights::read(&mut words)?;
            user_line(words, rights, true)
        }
        Vacm::View => view(rest),
    }
}

/// The types in front of an `auth...` line, such as `read,write`.
#[derive(Clone, Copy, Default)]
struct Rights {
    read: bool,
    write: bool,
    has_unknown: bool,
}

impl Rights {
    /// `None` if nothing follows the types.
    fn read(words: &mut Words<'_>) -> Option<Self> {
        let word = words.next()?;
        if words.is_finished() {
            return None;
        }
        let mut rights = Self::default();
        let Some(copy) = Short::copy(word.bytes()) else {
            // Too long for a list of six types. Judged like the worst case.
            return Some(Self {
                read: true,
                write: true,
                has_unknown: true,
            });
        };
        match copy.as_str() {
            Some(types) => types.split([',', '|', ':']).for_each(|name| rights.add(name)),
            None => rights.has_unknown = true,
        }
        Some(rights)
    }

    fn add(&mut self, name: &str) {
        match name {
            "read" => self.read = true,
            "write" => self.write = true,
            "notify" | "log" | "execute" | "net" | "" => {}
            _ => self.has_unknown = true,
        }
    }

    fn views(self, view: ViewRef<'_>) -> [Option<ViewRef<'_>>; 2] {
        [self.read.then_some(view), self.write.then_some(view)]
    }
}

/// The OID or `-V VIEW` after a community or user. What follows is a context,
/// which is not evaluated.
fn own_view<'a>(words: &mut Words<'a>) -> Option<ViewRef<'a>> {
    if words.is_finished() {
        return Some(ViewRef::Own(Extent::Whole));
    }
    if words.rest.starts_with(b"-V ") {
        words.next();
        return words.next().map(ViewRef::Named);
    }
    words.next().and_then(|oid| subtree(&oid)).map(ViewRef::Own)
}

/// White space and marks that change how snmpd reads a word the second time.
const REREAD: &[u8] = b" \t\r\x0B\x0C'\"\\#";

fn community_line(mut words: Words<'_>, family: Family, rights: Rights) -> Option<Entry<'_>> {
    let mut word = words.next()?;
    if word.is("-v") {
        // The version. Both are judged the same.
        words.next()?;
        word = words.next()?;
    }
    let source_word = words.next();
    let source = match &source_word {
        Some(source) => source_of(source, family),
        None => Source::Everyone,
    };
    if source == Source::Refused || word.is_empty() || word.is("COMMUNITY") {
        return None;
    }
    let [read, write] = rights.views(own_view(&mut words)?);
    // snmpd puts these words into a new line and reads that.
    let is_unclear = rights.has_unknown
        || word.is_longer_than(COMMUNITY_LEN)
        || word.contains_any(b"'\\")
        || source_word.is_some_and(|source| source.contains_any(REREAD));
    Some(Entry {
        community: Some(Community {
            word,
            source,
            family,
            security_name: None,
        }),
        grant: Some(Grant {
            group: Group::Internal,
            model: Model::Any,
            level: Level::NoAuth,
            read,
            write,
        }),
        is_unclear,
        ..Entry::default()
    })
}

fn com2sec(mut words: Words<'_>, family: Family) -> Option<Entry<'_>> {
    let mut name = words.next()?;
    if name.is("-Cn") {
        words.next()?;
        name = words.next()?;
    }
    let source = source_of(&words.next()?, family);
    let word = words.next()?;
    let is_refused = source == Source::Refused
        || name.is_empty()
        || word.is_empty()
        || word.is("COMMUNITY");
    if is_refused {
        return None;
    }
    Some(Entry {
        community: Some(Community {
            word,
            source,
            family,
            security_name: Some(name),
        }),
        is_unclear: name.is_longer_than(NAME_LEN) || word.is_longer_than(COMMUNITY_LEN),
        ..Entry::default()
    })
}

fn group(mut words: Words<'_>) -> Option<Entry<'_>> {
    let group = words.next()?;
    let model = Model::read(&words.next()?)?;
    let name = words.next()?;
    if group.is_empty() || name.is_empty() {
        return None;
    }
    Some(Entry {
        member: Some(Member {
            name,
            model,
            group: Group::Named(group),
        }),
        is_unclear: name.is_longer_than(NAME_LEN) || group.is_longer_than(NAME_LEN),
        ..Entry::default()
    })
}

/// `rouser`, `rwuser`, `authuser` and `authgroup` without their types.
fn user_line(mut words: Words<'_>, rights: Rights, is_group: bool) -> Option<Entry<'_>> {
    let mut name = words.next()?;
    let mut model = Model::User;
    if name.is("-s") {
        model = Model::read(&words.next()?)?;
        name = words.next()?;
    }
    if name.is_empty() {
        return None;
    }
    // Without a level, authentication is enough.
    let level = match words.next() {
        Some(level) => Level::read(&level)?,
        None => Level::Auth,
    };
    let [read, write] = rights.views(own_view(&mut words)?);
    let group = if is_group { Group::Named(name) } else { Group::OfUser(name) };
    Some(Entry {
        member: (!is_group).then_some(Member { name, model, group }),
        grant: Some(Grant {
            group,
            model,
            level,
            read,
            write,
        }),
        is_unclear: rights.has_unknown
            || name.is_longer_than(NAME_LEN)
            || name.contains_any(if is_group { REREAD } else { b"\"\\" }),
        ..Entry::default()
    })
}

/// Group, context, model, level and kind of context match of `access` and
/// `setaccess`.
fn access_head<'a>(fields: &mut Fields<'a>) -> Option<(Word<'a>, Model, Level)> {
    let group = fields.next()?;
    let _context = fields.next()?;
    let model = Model::read(&fields.next()?)?;
    let level = Level::read(&fields.next()?)?;
    let context_match = fields.next()?;
    let is_known = ["exact", "prefix", "0"].iter().any(|name| context_match.is(name));
    (is_known && !group.is_longer_than(NAME_LEN)).then_some((group, model, level))
}

/// A view name in an access line. `None` if it is missing or too long.
fn view_name<'a>(fields: &mut Fields<'a>) -> Option<ViewRef<'a>> {
    fields
        .next()
        .filter(|name| !name.is_longer_than(NAME_LEN))
        .map(ViewRef::Named)
}

fn grant_entry<'a>(
    (group, model, level): (Word<'a>, Model, Level),
    read: Option<ViewRef<'a>>,
    write: Option<ViewRef<'a>>,
    is_unclear: bool,
) -> Entry<'a> {
    Entry {
        grant: Some(Grant {
            group: Group::Named(group),
            model,
            level,
            read,
            write,
        }),
        is_unclear,
        ..Entry::default()
    }
}

fn access(rest: &[u8]) -> Option<Entry<'_>> {
    let mut fields = Fields { rest };
    let head = access_head(&mut fields)?;
    let read = view_name(&mut fields)?;
    let write = view_name(&mut fields)?;
    view_name(&mut fields)?;
    Some(grant_entry(head, Some(read), Some(write), false))
}

fn set_access(rest: &[u8]) -> Option<Entry<'_>> {
    let mut fields = Fields { rest };
    let head = access_head(&mut fields)?;
    let kind = fields.next()?;
    let view = view_name(&mut fields)?;
    let mut rights = Rights::default();
    let kind = Short::copy(kind.bytes())?;
    let kind = kind.as_str().filter(|kind| !kind.is_empty())?;
    rights.add(kind);
    if rights.has_unknown {
        return None;
    }
    let [read, write] = rights.views(view);
    Some(grant_entry(head, read, write, false))
}

fn auth_access(mut words: Words<'_>) -> Option<Entry<'_>> {
    let rights = Rights::read(&mut words)?;
    // The rest is split without quotation marks. The model comes after the group,
    // other than in the manual page.
    let mut fields = Fields { rest: words.rest };
    let group = fields.next()?;
    let mut model = Model::Any;
    let mut ahead = fields.clone();
    if ahead.next().is_some_and(|word| word.is_ignoring_case("-s")) {
        model = Model::read(&ahead.next()?)?;
        fields = ahead;
    }
    let view = view_name(&mut fields)?;
    let level = match fields.next() {
        Some(level) => Level::read(&level)?,
        None if matches!(model, Model::V1 | Model::V2c) => Level::NoAuth,
        None => Level::Auth,
    };
    if group.is_longer_than(NAME_LEN) {
        return None;
    }
    let [read, write] = rights.views(view);
    Some(grant_entry((group, model, level), read, write, rights.has_unknown))
}

fn view(rest: &[u8]) -> Option<Entry<'_>> {
    let mut fields = Fields { rest };
    let name = fields.next()?;
    let kind = fields.next()?;
    let extent = subtree(&fields.next()?)?;
    let is_included = kind.is("included");
    if !(is_included || kind.is("excluded")) || name.is_longer_than(NAME_LEN) {
        return None;
    }
    Some(Entry {
        view: Some(View {
            name,
            is_included,
            extent,
            has_wildcard: has_wildcard(fields.rest)?,
        }),
        ..Entry::default()
    })
}

/// Reads the mask, which takes the rest of the line. `None` if snmpd refuses it,
/// for example because it is a comment.
fn has_wildcard(rest: &[u8]) -> Option<bool> {
    let mut count = 0_usize;
    let mut has_wildcard = false;
    for part in rest.split(|byte| matches!(*byte, b' ' | b'.' | b':')) {
        let start = part.iter().position(|byte| *byte != b'\t').unwrap_or(part.len());
        let part = part.get(start..).unwrap_or_default();
        if part.is_empty() {
            continue;
        }
        let digits = part.strip_prefix(b"0x").unwrap_or(part);
        if !digits.first().is_some_and(u8::is_ascii_hexdigit) {
            return None;
        }
        has_wildcard |= !digits.eq_ignore_ascii_case(b"ff");
        count += 1;
    }
    (count <= MASK_LEN).then_some(has_wildcard)
}

/// How much an OID covers. `None` if it cannot be one. Names from MIB files are
/// not looked up and count as a part.
fn subtree(oid: &Word<'_>) -> Option<Extent> {
    const PATH: &[(&str, u32)] = &[("iso", 1), ("org", 3), ("dod", 6), ("internet", 1)];
    let first = oid.bytes().next()?;
    if first != b'.' && !first.is_ascii_alphanumeric() {
        return None;
    }
    let copy = Short::copy(oid.bytes());
    let Some(text) = copy.as_ref().and_then(Short::as_str) else {
        return Some(Extent::Part);
    };
    let text = text.strip_prefix('.').unwrap_or(text);
    let text = text.strip_suffix('.').unwrap_or(text);
    let start = text.split('.').next().unwrap_or_default();
    let skipped = PATH.iter().position(|(name, _)| *name == start).unwrap_or(0);
    let mut path = PATH.iter().skip(skipped);
    // Everything that an agent serves is below `.1.3.6.1`.
    let is_whole = text.is_empty()
        || text.split('.').all(|part| {
            path.next()
                .is_some_and(|(name, number)| part == *name || part.parse::<u32>() == Ok(*number))
        });
    Some(if is_whole { Extent::Whole } else { Extent::Part })
}

/// Reads the source of a community.
fn source_of(word: &Word<'_>, family: Family) -> Source {
    if word.is_empty() || (family != Family::Unix && word.starts_with("NETWORK")) {
        return Source::Refused;
    }
    if family == Family::Unix {
        return Source::Local;
    }
    if word.is("default") {
        return Source::Everyone;
    }
    let copy = Short::copy(word.bytes());
    let Some(text) = copy.as_ref().and_then(Short::as_str) else {
        return Source::HostName;
    };
    match family {
        Family::V4 => ipv4(text),
        Family::V6 => ipv6(text),
        // A path is only an address of a Unix socket.
        _ if text.starts_with('/') => Source::Local,
        _ => ipv4(text).max(ipv6(text)),
    }
}

/// Denied, address and mask.
fn split_source(text: &str) -> (bool, &str, &str) {
    let (is_denied, text) = match text.strip_prefix('!') {
        Some(text) => (true, text),
        None => (false, text),
    };
    let (address, mask) = text.split_once('/').unwrap_or((text, ""));
    (is_denied, address, mask)
}

fn ipv4(text: &str) -> Source {
    let (is_denied, address, mask) = split_source(text);
    let mask = if mask.is_empty() {
        u32::MAX
    } else if let Ok(len) = mask.trim_start().parse::<u32>() {
        match len {
            0 => 0,
            1..=32 => u32::MAX << (32 - len),
            _ => return Source::Refused,
        }
    } else if let Ok(mask) = mask.parse::<Ipv4Addr>() {
        u32::from(mask)
    } else {
        return Source::Refused;
    };
    let Ok(network) = address.parse::<Ipv4Addr>() else {
        return if address.is_empty() || address.parse::<Ipv6Addr>().is_ok() {
            Source::Refused
        } else if is_denied {
            Source::Denied
        } else {
            Source::HostName
        };
    };
    let network = u32::from(network);
    if network & !mask != 0 {
        Source::Refused
    } else if is_denied {
        Source::Denied
    } else if mask.count_ones() < 8 {
        Source::Everyone
    } else if network == 0 && mask == u32::MAX {
        Source::Nobody
    } else if network >> 24 == 127 && mask >> 24 == 0xFF {
        Source::Local
    } else {
        Source::Network
    }
}

fn ipv6(text: &str) -> Source {
    /// IPv4 addresses in IPv6 form.
    const MAPPED: u128 = 0xFFFF << 32;
    let (is_denied, address, mask) = split_source(text);
    let mask = if mask.is_empty() {
        u128::MAX
    } else if let Ok(len) = mask.trim_start().parse::<u32>() {
        match len {
            0 => 0,
            1..=128 => u128::MAX << (128 - len),
            _ => return Source::Refused,
        }
    } else if let Ok(mask) = mask.parse::<Ipv6Addr>() {
        u128::from(mask)
    } else {
        return Source::Refused;
    };
    let Ok(network) = address.parse::<Ipv6Addr>() else {
        return if address.is_empty() {
            Source::Refused
        } else if address.parse::<Ipv4Addr>().is_ok() {
            Source::OtherFamily
        } else if is_denied {
            Source::Denied
        } else {
            Source::HostName
        };
    };
    let network = u128::from(network);
    // Unique local fc00::/7 and link local fe80::/10 are large but not global.
    let is_inside = |prefix: u128, len: u32| {
        let part = u128::MAX << (128 - len);
        mask & part == part && network & part == prefix
    };
    let is_private = is_inside(0xFC << 120, 7) || is_inside(0xFE80 << 112, 10);
    let is_all_ipv4 = is_inside(MAPPED, 96) && mask.count_ones() < 96 + 8;
    if network & !mask != 0 {
        Source::Refused
    } else if is_denied {
        Source::Denied
    } else if (mask.count_ones() < 16 && !is_private) || is_all_ipv4 {
        Source::Everyone
    } else if network == 0 && mask == u128::MAX {
        Source::Nobody
    } else if network == 1 && mask == u128::MAX {
        Source::Local
    } else {
        Source::Network
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(text: &str) -> Word<'_> {
        Words::new(text.as_bytes()).next().unwrap()
    }

    #[test]
    fn sources() {
        let cases = [
            ("default", Family::V4, Source::Everyone),
            ("0.0.0.0/0", Family::V4, Source::Everyone),
            ("0.0.0.0/0.0.0.0", Family::V4, Source::Everyone),
            ("0.0.0.0/1", Family::V4, Source::Everyone),
            ("128.0.0.0/1", Family::V4, Source::Everyone),
            ("0.0.0.1/0.0.0.1", Family::V4, Source::Everyone),
            ("\\0.0.0.0/0", Family::V4, Source::Everyone),
            ("10.0.0.0/7", Family::V4, Source::Everyone),
            ("10.0.0.0/8", Family::V4, Source::Network),
            ("192.0.2.0/255.255.255.0", Family::V4, Source::Network),
            ("192.0.2.7", Family::V4, Source::Network),
            ("192.0.2.7/", Family::V4, Source::Network),
            ("127.0.0.1", Family::V4, Source::Local),
            ("127.0.0.0/8", Family::V4, Source::Local),
            ("0.0.0.0", Family::V4, Source::Nobody),
            ("!192.0.2.0/24", Family::V4, Source::Denied),
            ("!gateway", Family::V4, Source::Denied),
            ("localhost", Family::V4, Source::HostName),
            ("Default", Family::V4, Source::HostName),
            ("192.0.2.7/24", Family::V4, Source::Refused),
            ("192.0.2.0/33", Family::V4, Source::Refused),
            ("192.0.2.0/x", Family::V4, Source::Refused),
            ("NETWORK/24", Family::V4, Source::Refused),
            ("2001:db8::1", Family::V4, Source::Refused),
            ("\"\"", Family::V4, Source::Refused),
            ("default", Family::V6, Source::Everyone),
            ("::/0", Family::V6, Source::Everyone),
            ("2000::/3", Family::V6, Source::Everyone),
            ("::ffff:0.0.0.0/96", Family::V6, Source::Everyone),
            ("::ffff:10.0.0.0/104", Family::V6, Source::Network),
            ("fc00::/7", Family::V6, Source::Network),
            ("fe80::/10", Family::V6, Source::Network),
            ("fe00::/7", Family::V6, Source::Everyone),
            ("2001:db8::/32", Family::V6, Source::Network),
            ("::1", Family::V6, Source::Local),
            ("::", Family::V6, Source::Nobody),
            ("!::/0", Family::V6, Source::Denied),
            ("192.0.2.7", Family::V6, Source::OtherFamily),
            ("2001:db8::1/32", Family::V6, Source::Refused),
            ("2001:db8::/129", Family::V6, Source::Refused),
            ("default", Family::Unix, Source::Local),
            ("/run/x", Family::Unix, Source::Local),
            ("default", Family::All, Source::Everyone),
            ("192.0.2.7", Family::All, Source::Network),
            ("2001:db8::/32", Family::All, Source::Network),
            ("/run/x", Family::All, Source::Local),
        ];
        for (text, family, expected) in cases {
            assert_eq!(source_of(&word(text), family), expected, "{text} {family:?}");
        }
    }

    #[test]
    fn subtrees() {
        for whole in [
            ".1", "1", ".", "1.", ".1.3", "1.3.6.1", ".01.3", "iso", ".iso.org", "iso.3.6.1",
            "internet", "dod.1",
        ] {
            assert_eq!(subtree(&word(whole)), Some(Extent::Whole), "{whole}");
        }
        for part in [".1.3.6.1.2.1", "system", ".2", ".1.4", "org.1", "internet.2", "1..3"] {
            assert_eq!(subtree(&word(part)), Some(Extent::Part), "{part}");
        }
        for none in ["-V", "\"\"", "\\\\"] {
            assert_eq!(subtree(&word(none)), None, "{none}");
        }
    }

    #[test]
    fn masks() {
        assert_eq!(has_wildcard(b""), Some(false));
        assert_eq!(has_wildcard(b" ff:FF.0xff"), Some(false));
        assert_eq!(has_wildcard(b" ff a0"), Some(true));
        assert_eq!(has_wildcard(b" # all"), None);
        assert_eq!(has_wildcard(b" xyz"), None);
        assert_eq!(has_wildcard(&b"ff ".repeat(MASK_LEN)), Some(false));
        assert_eq!(has_wildcard(&b"ff ".repeat(MASK_LEN + 1)), None);
    }

    #[test]
    fn groups_of_users() {
        let named = |text| Group::Named(word(text));
        assert!(Group::OfUser(word("alice")).same_as(named("grpalice")));
        assert!(Group::OfUser(word("a-b")).same_as(Group::OfUser(word("a_b"))));
        assert!(!Group::OfUser(word("alice")).same_as(named("alice")));
        // 28 characters of the name count.
        let long = "a234567890123456789012345678";
        assert!(Group::OfUser(word("a234567890123456789012345678x"))
            .same_as(Group::OfUser(word(long))));
        assert!(!Group::Internal.same_as(Group::Internal));
    }

    #[test]
    fn levels_and_models() {
        let grant = |keyword, rest: &'static str| {
            parse(keyword, rest.as_bytes()).and_then(|entry| entry.grant)
        };
        let user = Vacm::User { writes: false };
        assert_eq!(grant(user, "alice").unwrap().level, Level::Auth);
        assert_eq!(grant(user, "alice PRIV").unwrap().level, Level::Priv);
        assert_eq!(grant(user, "-s tsm alice noauth").unwrap().model, Model::Other);
        assert!(grant(user, "alice yes").is_none());
        assert!(grant(user, "-s USM alice").is_none());

        let auth = Vacm::AuthAccess;
        assert_eq!(grant(auth, "read g v").unwrap().level, Level::Auth);
        assert_eq!(grant(auth, "read g -s v2c v").unwrap().level, Level::NoAuth);
        assert_eq!(grant(auth, "read g v noauth").unwrap().model, Model::Any);
        assert!(grant(auth, "read -s v2c g v").is_none());

        assert!(Model::Any.fits(Model::V1) && !Model::V1.fits(Model::V2c));
    }

    #[test]
    fn refused_lines() {
        let community = Vacm::Community {
            family: Family::V4,
            writes: true,
        };
        let v4 = Vacm::Com2sec(Family::V4);
        for (keyword, rest) in [
            (community, ""),
            (community, "\"\""),
            (community, "COMMUNITY"),
            (community, "-v 2c"),
            (community, "c 192.0.2.1/24"),
            (community, "c default -V"),
            (community, "c default -V\tv"),
            (Vacm::AuthCommunity, "read"),
            (v4, "name default"),
            (v4, "-Cn ctx name default"),
            (v4, "name default COMMUNITY"),
            (Vacm::Group, "g v3 name"),
            (Vacm::Group, "g usm"),
            (Vacm::Access, "g \"\" any noauth exact all all"),
            (Vacm::Access, "g \"\" any noauth Exact all all all"),
            (Vacm::Access, "g any noauth exact all all all"),
            (Vacm::SetAccess, "g \"\" any noauth exact all read"),
            (Vacm::View, "v include .1"),
            (Vacm::View, "v included"),
            (Vacm::View, "v included .1 # all"),
        ] {
            assert!(parse(keyword, rest.as_bytes()).is_none(), "{rest}");
        }
        assert!(parse(community, b"-v 2c c default -V v ctx").is_some());
        assert!(parse(Vacm::SetAccess, b"g \"\" any noauth exact write all").is_some());
        assert!(parse(Vacm::View, b"v included .1 80 # all").is_none());
    }
}
