//! Rules: for whom they are, what they are about, and which one wins.

use crate::finding::Place;
use crate::item::Item;
use crate::value::{is_blank, Value};
use crate::xml::Tag;

/// Denies that are compared with the allows.
const MAX_DENIES: usize = 32;
/// Attributes of such a deny.
const MAX_VALUES: usize = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Who {
    /// Everybody, or so many that it makes no difference.
    Everyone,
    Root,
    Some,
}

/// The bus applies rules in rising order of these numbers. The last one wins.
const DEFAULT: u8 = 0;
const GROUP: u8 = 1;
const USER: u8 = 2;
const CONSOLE: u8 = 3;
const NO_CONSOLE: u8 = 4;
const MANDATORY: u8 = 5;

/// For whom the rules of a policy are.
#[derive(Clone, Copy)]
pub(crate) struct Subject<'a> {
    pub(crate) who: Who,
    rank: u8,
    /// The user or group as it stands in the file.
    name: Option<&'a str>,
    pub(crate) is_unclear: bool,
}

impl<'a> Subject<'a> {
    pub(crate) fn of(policy: &Tag<'a>) -> Self {
        let unclear = Self {
            who: Who::Everyone,
            rank: MANDATORY,
            name: None,
            is_unclear: true,
        };
        let clear = |who, rank, name| Self {
            who,
            rank,
            name,
            is_unclear: false,
        };
        let context = policy.get(Item::Context);
        let user = policy.get(Item::User);
        let group = policy.get(Item::Group);
        let at_console = policy.get(Item::AtConsole);
        match (context, user, group, at_console) {
            (Some(context), None, None, None) if context.is("default") => {
                clear(Who::Everyone, DEFAULT, None)
            }
            (Some(context), None, None, None) if context.is("mandatory") => {
                clear(Who::Everyone, MANDATORY, None)
            }
            (None, Some(user), None, None) if is_account(user) => {
                let who = if user.is_one_of(&["root", "0"]) {
                    Who::Root
                } else if user.is_one_of(&["*", "nobody", "65534"]) {
                    // Many services may share this account.
                    Who::Everyone
                } else {
                    Who::Some
                };
                clear(who, USER, Some(user.raw()))
            }
            (None, None, Some(group), None) if is_account(group) => {
                let who = if group.is_one_of(&["root", "0"]) {
                    Who::Root
                } else if group.is_one_of(&["*", "users", "100", "nogroup", "nobody", "65534"]) {
                    Who::Everyone
                } else {
                    Who::Some
                };
                clear(who, GROUP, Some(group.raw()))
            }
            // Which users that are depends on the system.
            (None, None, None, Some(value)) if value.is("true") => {
                clear(Who::Everyone, CONSOLE, None)
            }
            (None, None, None, Some(value)) if value.is("false") => {
                clear(Who::Everyone, NO_CONSOLE, None)
            }
            _ => unclear,
        }
    }

    pub(crate) const fn is_console(self) -> bool {
        matches!(self.rank, CONSOLE | NO_CONSOLE)
    }

    /// Whether the policy names a user or a group.
    pub(crate) const fn is_named(self) -> bool {
        self.name.is_some()
    }

    /// Whether these rules come after all others, wherever they stand.
    pub(crate) const fn is_mandatory(self) -> bool {
        self.rank == MANDATORY
    }

    /// Whether everybody for whom `other` is, is also meant here. `at_console` can
    /// mean any user or group, and wins over rules for them.
    fn includes(self, other: Subject<'_>) -> bool {
        if matches!(self.rank, DEFAULT | MANDATORY) || (self.is_console() && other.is_named()) {
            return true;
        }
        self.rank == other.rank
            && match (self.name, other.name) {
                (Some(own), Some(other)) => {
                    Value::attribute(own).is_same_as(Value::attribute(other))
                }
                (None, None) => true,
                _ => false,
            }
    }
}

fn is_account(name: Value<'_>) -> bool {
    name.chars().next().is_some() && !name.chars().any(is_blank)
}

pub(crate) struct Rule<'t, 'a> {
    pub(crate) is_allow: bool,
    pub(crate) subject: Subject<'a>,
    pub(crate) tag: &'t Tag<'a>,
}

/// What a rule is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Owning a name.
    Own,
    /// Connecting to the bus.
    Connect,
    Send,
    Receive,
    Empty,
    /// Attributes that cannot stand together.
    Conflict,
}

const SEND: [Item; 9] = [
    Item::SendInterface,
    Item::SendMember,
    Item::SendError,
    Item::SendBroadcast,
    Item::SendDestination,
    Item::SendDestinationPrefix,
    Item::SendType,
    Item::SendPath,
    Item::SendRequestedReply,
];

const RECEIVE: [Item; 7] = [
    Item::ReceiveInterface,
    Item::ReceiveMember,
    Item::ReceiveError,
    Item::ReceiveSender,
    Item::ReceiveType,
    Item::ReceivePath,
    Item::ReceiveRequestedReply,
];

/// Attributes that decide which messages, names or users a rule meets.
const COMPARED: [Item; 23] = [
    Item::User,
    Item::Group,
    Item::Own,
    Item::OwnPrefix,
    Item::SendInterface,
    Item::SendMember,
    Item::SendError,
    Item::SendDestination,
    Item::SendDestinationPrefix,
    Item::SendPath,
    Item::ReceiveInterface,
    Item::ReceiveMember,
    Item::ReceiveError,
    Item::ReceiveSender,
    Item::ReceivePath,
    // The names end here, see `NAMES`.
    Item::SendBroadcast,
    Item::SendType,
    Item::SendRequestedReply,
    Item::ReceiveType,
    Item::ReceiveRequestedReply,
    Item::Eavesdrop,
    Item::MinFds,
    Item::MaxFds,
];
const NAMES: usize = 15;

pub(crate) fn kind(tag: &Tag<'_>) -> Kind {
    let has_both = |one, other| tag.has(one) && tag.has(other);
    let is_own = tag.has_one_of(&[Item::Own, Item::OwnPrefix]);
    let is_connect = tag.has_one_of(&[Item::User, Item::Group]);
    if has_both(Item::Own, Item::OwnPrefix) || has_both(Item::User, Item::Group) {
        return Kind::Conflict;
    }
    let is_send = tag.has_one_of(&SEND);
    let is_receive = tag.has_one_of(&RECEIVE);
    match (is_own, is_connect, is_send, is_receive) {
        (true, false, false, false) => Kind::Own,
        (false, true, false, false) => Kind::Connect,
        (false, false, true, false) => Kind::Send,
        (false, false, false, true) => Kind::Receive,
        (false, false, false, false) if tag.has(Item::Eavesdrop) => Kind::Receive,
        (false, false, false, false) => Kind::Empty,
        _ => Kind::Conflict,
    }
}

/// Whether an attribute has no meaning next to the others. dbus-broker leaves it out
/// and applies the rest of the rule, so the rule is judged without it.
pub(crate) fn is_superfluous(tag: &Tag<'_>, kind: Kind, attribute: Item) -> bool {
    match attribute {
        Item::SendDestinationPrefix => tag.has(Item::SendDestination),
        Item::Eavesdrop | Item::MinFds | Item::MaxFds => {
            matches!(kind, Kind::Own | Kind::Connect)
        }
        _ => false,
    }
}

/// The value of `send_destination_prefix`, unless it is superfluous.
pub(crate) fn destination_prefix<'a>(tag: &Tag<'a>) -> Option<Value<'a>> {
    tag.get(Item::SendDestinationPrefix)
        .filter(|_| !tag.has(Item::SendDestination))
}

/// The value of an attribute, unless it matches everything.
pub(crate) fn limit<'a>(tag: &Tag<'a>, attribute: Item) -> Option<Value<'a>> {
    tag.get(attribute).filter(|value| !value.is_any())
}

/// Whether a send rule is about method calls, among others.
pub(crate) fn passes_calls(tag: &Tag<'_>) -> bool {
    !tag.is(Item::SendBroadcast, "true")
        && !tag
            .get(Item::SendType)
            .is_some_and(|value| value.is_one_of(&["signal", "method_return", "error"]))
}

/// Whether a send or receive rule is about replies, among others.
pub(crate) fn passes_replies(tag: &Tag<'_>) -> bool {
    !tag.is(Item::SendBroadcast, "true")
        && ![Item::SendType, Item::ReceiveType].iter().any(|item| {
            tag.get(*item)
                .is_some_and(|value| value.is_one_of(&["signal", "method_call"]))
        })
}

/// Whether the bus can understand the value of an attribute of a rule.
pub(crate) fn is_valid(attribute: Item, value: Value<'_>) -> bool {
    match attribute {
        Item::Own
        | Item::SendInterface
        | Item::SendError
        | Item::SendDestination
        | Item::ReceiveInterface
        | Item::ReceiveError
        | Item::ReceiveSender => value.is_any() || value.is_dotted_name(),
        // A prefix is never a pattern.
        Item::OwnPrefix | Item::SendDestinationPrefix => value.is_name(),
        Item::SendMember | Item::ReceiveMember => {
            value.is_any() || (value.is_name() && !value.is_dotted_name())
        }
        Item::SendPath | Item::ReceivePath => value.is_any() || value.is_object_path(),
        Item::SendType | Item::ReceiveType => {
            value.is_one_of(&["method_call", "method_return", "signal", "error", "*"])
        }
        Item::SendBroadcast
        | Item::SendRequestedReply
        | Item::ReceiveRequestedReply
        | Item::Eavesdrop
        | Item::Log => value.is_one_of(&["true", "false"]),
        Item::MinFds | Item::MaxFds => value.is_number(),
        Item::User | Item::Group => is_account(value),
        _ => true,
    }
}

#[derive(Clone, Copy)]
struct Deny<'a> {
    kind: Kind,
    subject: Subject<'a>,
    place: Place,
    order: u32,
    values: [Option<(Item, &'a str)>; MAX_VALUES],
}

impl<'a> Deny<'a> {
    /// The value of an attribute, unless it matches everything.
    fn get(&self, attribute: Item) -> Option<Value<'a>> {
        self.values
            .iter()
            .flatten()
            .find(|(item, _)| *item == attribute)
            .map(|&(_, raw)| Value::attribute(raw))
            .filter(|value| !value.is_any())
    }

    fn is(&self, attribute: Item, text: &str) -> bool {
        self.get(attribute).is_some_and(|value| value.is(text))
    }

    /// Whether an allow with these attributes meets all that this deny meets. For a
    /// deny of all types of sent messages, method calls are what counts, and for the
    /// number of file descriptors the smallest that the deny meets.
    fn is_covered_by(&self, allow: &Tag<'_>) -> bool {
        COMPARED.iter().all(|attribute| {
            if is_superfluous(allow, self.kind, *attribute) {
                return true;
            }
            let allowed = limit(allow, *attribute);
            match attribute {
                Item::Eavesdrop => !self.is(*attribute, "true") || allow.is(*attribute, "true"),
                // Only for replies. For other messages the bus ignores it.
                Item::SendRequestedReply | Item::ReceiveRequestedReply => {
                    !self.is_for_replies()
                        || allow.is(Item::SendRequestedReply, "false")
                        || allow.is(Item::ReceiveRequestedReply, "false")
                }
                // A message that is no error has no such name, and the rule meets it.
                Item::SendError | Item::ReceiveError if !self.is_for_replies() => true,
                Item::SendBroadcast => self.is_met_by_broadcast(allowed),
                Item::SendType | Item::ReceiveType => {
                    allowed.map_or(true, |allowed| self.is_met_by_type(*attribute, allowed))
                }
                Item::MinFds => {
                    let number = |value: Option<Value<'_>>| value.and_then(Value::number);
                    let fewest = number(self.get(Item::MinFds)).unwrap_or(0);
                    number(allowed).unwrap_or(0) <= fewest
                        && number(allow.get(Item::MaxFds)).unwrap_or(u32::MAX) >= fewest
                }
                // Compared together with the other one.
                Item::MaxFds => true,
                _ => allowed.map_or(true, |allowed| self.is_met(*attribute, allowed)),
            }
        })
    }

    /// `send_broadcast="true"` means signals without a destination, `false` all other
    /// messages.
    fn is_met_by_broadcast(&self, allowed: Option<Value<'_>>) -> bool {
        let is_broadcast = self.is(Item::SendBroadcast, "true");
        match allowed {
            Some(allowed) if allowed.is("true") => is_broadcast,
            Some(allowed) if allowed.is("false") => {
                let may_be_broadcast = self.is(Item::SendType, "signal")
                    && !self.is(Item::SendBroadcast, "false")
                    && self.get(Item::SendDestination).is_none()
                    && self.get(Item::SendDestinationPrefix).is_none();
                !is_broadcast && !may_be_broadcast
            }
            _ => true,
        }
    }

    fn is_met_by_type(&self, attribute: Item, allowed: Value<'_>) -> bool {
        if !allowed.is_one_of(&["method_call", "method_return", "signal", "error"]) {
            // Another value is left out, see `is_valid`.
            return true;
        }
        match self.get(attribute) {
            Some(denied) => denied.is_same_as(allowed),
            None if attribute == Item::ReceiveType => false,
            None if self.is(Item::SendBroadcast, "true") => allowed.is("signal"),
            None => allowed.is("method_call"),
        }
    }

    /// Such a deny is by default about replies that nobody asked for.
    fn is_for_replies(&self) -> bool {
        [Item::SendType, Item::ReceiveType].iter().any(|item| {
            self.get(*item)
                .is_some_and(|value| value.is_one_of(&["method_return", "error"]))
        })
    }

    fn is_met(&self, attribute: Item, allowed: Value<'_>) -> bool {
        let denied = self.get(attribute);
        let is_below = |name| {
            [denied, self.get(name)]
                .into_iter()
                .flatten()
                .any(|denied| denied.is_at_or_below(allowed))
        };
        match attribute {
            Item::OwnPrefix => is_below(Item::Own),
            Item::SendDestinationPrefix => is_below(Item::SendDestination),
            _ => denied.is_some_and(|denied| denied.is_same_as(allowed)),
        }
    }
}

/// How an allow relates to a deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Relation {
    /// The allow comes later and wins.
    Lifted,
    /// The deny comes later, but only if the files are read in this order.
    DependsOnOrder,
}

/// The denies about something in particular. A general one, such as
/// `<deny own="*"/>`, is there to have exceptions.
pub(crate) struct Denies<'a> {
    items: [Option<Deny<'a>>; MAX_DENIES],
    /// The first deny that is not stored, and their number.
    pub(crate) skipped: Option<(Place, u32)>,
}

impl<'a> Denies<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_DENIES],
            skipped: None,
        }
    }

    /// `order` is the number of the rule in all files.
    pub(crate) fn add(&mut self, rule: &Rule<'_, 'a>, place: Place, order: u32) {
        let kind = kind(rule.tag);
        let has_meaning = |attribute| !is_superfluous(rule.tag, kind, attribute);
        let is_specific = COMPARED
            .iter()
            .take(NAMES)
            .any(|attribute| limit(rule.tag, *attribute).is_some() && has_meaning(*attribute));
        if matches!(kind, Kind::Empty | Kind::Conflict) || !is_specific {
            return;
        }
        let mut deny = Deny {
            kind,
            subject: rule.subject,
            place,
            order,
            values: [None; MAX_VALUES],
        };
        let mut fits = true;
        let mut free = deny.values.iter_mut();
        for attribute in COMPARED {
            if let Some(value) = rule.tag.get(attribute).filter(|_| has_meaning(attribute)) {
                match free.next() {
                    Some(slot) => *slot = Some((attribute, value.raw())),
                    None => fits = false,
                }
            }
        }
        match self.items.iter_mut().find(|item| item.is_none()) {
            Some(slot) if fits => *slot = Some(deny),
            _ => {
                let (first, count) = self.skipped.unwrap_or((place, 0));
                self.skipped = Some((first, count.saturating_add(1)));
            }
        }
    }

    /// Looks for a deny that this allow makes useless. `may_change_order` says
    /// whether the bus may read the two files in another order.
    pub(crate) fn compare(
        &self,
        allow: &Rule<'_, '_>,
        order: u32,
        may_change_order: impl Fn(usize) -> bool,
    ) -> Option<(Relation, Place)> {
        let kind = kind(allow.tag);
        let mut result = None;
        for deny in self.items.iter().flatten() {
            if deny.kind != kind
                || !allow.subject.includes(deny.subject)
                || !deny.is_covered_by(allow.tag)
            {
                continue;
            }
            let has_same_rank = allow.subject.rank == deny.subject.rank;
            if allow.subject.rank > deny.subject.rank || (has_same_rank && order > deny.order) {
                return Some((Relation::Lifted, deny.place));
            }
            if has_same_rank && result.is_none() && may_change_order(deny.place.file) {
                result = Some((Relation::DependsOnOrder, deny.place));
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::walk::{walk, Step};
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    /// The kind of `<allow attributes/>`, and whether all values are valid.
    fn read(attributes: &str) -> (Kind, bool) {
        let text = format!(
            "<busconfig><policy context='default'><allow {attributes}/></policy></busconfig>"
        );
        let mut result = None;
        walk(&text, &mut |step| {
            if let Step::Rule(rule) = step {
                let is_valid = Item::attributes()
                    .all(|item| rule.tag.get(item).map_or(true, |value| is_valid(item, value)));
                result = Some((kind(rule.tag), is_valid));
            }
        });
        result.unwrap_or((Kind::Empty, false))
    }

    #[test]
    fn kinds() {
        for (attributes, expected) in [
            ("own='*'", Kind::Own),
            ("own_prefix='a.b'", Kind::Own),
            ("user='*'", Kind::Connect),
            ("send_type='signal' eavesdrop='true' max_fds='0'", Kind::Send),
            ("eavesdrop='true'", Kind::Receive),
            ("receive_sender='a.b' min_fds='1'", Kind::Receive),
            ("", Kind::Empty),
            ("log='true' max_fds='1'", Kind::Empty),
            ("own='a.b' own_prefix='a.b'", Kind::Conflict),
            ("user='a' group='a'", Kind::Conflict),
            ("send_path='/' receive_path='/'", Kind::Conflict),
            ("user='a' send_path='/'", Kind::Conflict),
            ("own='a.b' send_path='/' eavesdrop='true'", Kind::Conflict),
            // One attribute has no meaning here. The rest is still a rule.
            ("send_destination='a.b' send_destination_prefix='a.b'", Kind::Send),
            ("own='a.b' eavesdrop='true'", Kind::Own),
            ("user='a' min_fds='0' max_fds='1'", Kind::Connect),
        ] {
            assert_eq!(read(attributes).0, expected, "{attributes}");
        }
    }

    #[test]
    fn values() {
        for attributes in [
            "send_destination='*' send_interface='a.b' send_member='M' send_path='/a' send_type='*'",
            "own_prefix='a'",
            "send_broadcast='false' send_requested_reply='true' log='true' max_fds='12'",
            "user='12'",
        ] {
            assert!(read(attributes).1, "{attributes}");
        }
        for attributes in [
            "own='a.*'",
            "own=''",
            "own_prefix='*'",
            "send_destination='a'",
            "send_member='a.b'",
            "send_path='a'",
            "send_type='call'",
            "eavesdrop='yes'",
            "max_fds='x'",
            "user=' a'",
        ] {
            assert!(!read(attributes).1, "{attributes}");
        }
    }

    #[test]
    fn subjects() {
        let of = |attributes: &str| {
            let text = format!("<busconfig><policy {attributes}><deny/></policy></busconfig>");
            let mut result = String::new();
            walk(&text, &mut |step| {
                if let Step::Rule(Rule { subject, .. }) = step {
                    result = format!("{:?} {} {}", subject.who, subject.rank, subject.is_unclear);
                }
            });
            result
        };
        for (attributes, expected) in [
            ("context='default'", "Everyone 0 false"),
            ("context='mandatory'", "Everyone 5 false"),
            ("group='audio'", "Some 1 false"),
            ("group='users'", "Everyone 1 false"),
            ("user='&#114;oot'", "Root 2 false"),
            ("user='0'", "Root 2 false"),
            ("user='nobody'", "Everyone 2 false"),
            ("user='updater'", "Some 2 false"),
            ("at_console='true'", "Everyone 3 false"),
            ("at_console='false'", "Everyone 4 false"),
            ("", "Everyone 5 true"),
            ("context='Default'", "Everyone 5 true"),
            ("user=''", "Everyone 5 true"),
            ("user='a' context='default'", "Everyone 5 true"),
            ("at_console='yes'", "Everyone 5 true"),
        ] {
            assert_eq!(of(attributes), expected, "{attributes}");
        }
    }

    /// Compares the only deny with the only allow.
    fn relation(text: &str) -> Option<Relation> {
        let text = format!("<busconfig>{text}</busconfig>");
        let mut denies = Denies::new();
        let mut order = 0;
        walk(&text, &mut |step| {
            if let Step::Rule(rule) = step {
                order += 1;
                if !rule.is_allow {
                    denies.add(&rule, Place::new(1, rule.tag.line), order);
                }
            }
        });
        let mut result = None;
        order = 0;
        walk(&text, &mut |step| {
            if let Step::Rule(rule) = step {
                order += 1;
                if rule.is_allow {
                    result = denies.compare(&rule, order, |_| true);
                }
            }
        });
        result.map(|(relation, _)| relation)
    }

    #[test]
    fn attributes_that_cover_others() {
        for (deny, allow, is_covered) in [
            ("own='a.b'", "own='a.b'", true),
            ("own='a.b'", "own='*'", true),
            ("own='a.b'", "own='a.b.c'", false),
            ("own='a.b.c'", "own_prefix='a.b'", true),
            ("own_prefix='a.b.c'", "own_prefix='a.b'", true),
            ("own_prefix='a.b'", "own_prefix='a.b.c'", false),
            ("own='*'", "own='*'", false),
            ("send_destination='a.b'", "send_destination='a.b'", true),
            ("send_destination='a.b'", "send_destination='&#97;.b' send_type='method_call'", true),
            ("send_destination='a.b'", "send_destination='a.b' send_type='signal'", false),
            ("send_destination='a.b'", "send_destination='a.b' send_member='M'", false),
            ("send_destination='a.b' send_member='M'", "send_destination='a.b'", true),
            ("send_destination='a.b.c'", "send_destination_prefix='a.b'", true),
            ("send_destination='a.b' send_interface='c.d'", "send_interface='c.d'", true),
            ("send_destination='a.b' send_interface='c.d'", "send_interface='c.e'", false),
            ("send_destination='a.b' eavesdrop='true'", "send_destination='a.b'", false),
            ("send_path='/' send_requested_reply='false'", "send_path='/'", true),
            ("send_path='/' send_type='error'", "send_path='/'", false),
            ("send_path='/' send_type='error'", "send_path='/' send_requested_reply='false'", true),
            ("send_path='/' send_type='error'", "send_path='/' send_type='signal'", false),
            ("receive_sender='a.b'", "send_destination='a.b'", false),
            ("receive_sender='a.b'", "receive_type='signal'", false),
            ("receive_sender='a.b'", "eavesdrop='true'", true),
            ("user='a'", "user='*'", true),
            ("user='a'", "group='*'", true),
            // `*` in a deny is the same as no limit.
            ("send_destination='a.b' send_type='*'", "send_path='*' send_type='method_call'", true),
            // An allow for everything but broadcasts, and one for broadcasts only.
            ("send_destination='a.b'", "send_destination='a.b' send_broadcast='false'", true),
            ("send_destination='a.b'", "send_destination='a.b' send_broadcast='true'", false),
            ("send_interface='a.b' send_type='signal'", "send_broadcast='false'", false),
            ("send_destination='a.b' send_type='signal'", "send_broadcast='false'", true),
            ("send_interface='a.b' send_broadcast='true'", "send_broadcast='false'", false),
            ("send_interface='a.b' send_broadcast='true'", "send_type='method_call'", false),
            ("send_interface='a.b' send_broadcast='true'", "send_type='signal'", true),
            // Numbers of file descriptors. The smallest that the deny meets counts.
            ("send_destination='a.b'", "send_type='*' min_fds='0'", true),
            ("send_destination='a.b'", "send_type='*' min_fds='1'", false),
            ("send_destination='a.b'", "send_type='*' max_fds='00'", true),
            ("send_destination='a.b' min_fds='1'", "send_type='*' max_fds='0'", false),
            ("send_destination='a.b' min_fds='2'", "send_type='*' min_fds='1' max_fds='2'", true),
            ("send_destination='a.b' min_fds='2'", "send_type='*' min_fds='3'", false),
            ("receive_sender='a.b' min_fds='1'", "receive_sender='*'", true),
            // The name of an error does not limit calls.
            ("send_destination='a.b'", "send_error='a.b'", true),
            ("send_destination='a.b' send_type='error'", "send_error='a.b'", false),
            // A value that no bus knows does not limit the allow.
            ("send_destination='a.b'", "send_destination='a.b' send_type='call'", true),
            // Attributes without a meaning next to the others.
            ("own='a.b'", "own='a.b' eavesdrop='true' min_fds='1'", true),
            ("own='a.b' eavesdrop='true'", "own='a.b'", true),
            (
                "send_destination='a.b'",
                "send_destination='a.b' send_destination_prefix='c.d'",
                true,
            ),
            (
                "send_destination='a.b' send_destination_prefix='c.d'",
                "send_destination_prefix='c.d'",
                false,
            ),
            // The rest of this deny is a general one.
            (
                "send_destination='*' send_destination_prefix='c.d'",
                "send_destination='*'",
                false,
            ),
        ] {
            let text =
                format!("<policy context='default'><deny {deny}/><allow {allow}/></policy>");
            let expected = is_covered.then_some(Relation::Lifted);
            assert_eq!(relation(&text), expected, "{deny} / {allow}");
        }
    }

    #[test]
    fn order() {
        let text = |first: &str, second: &str| {
            format!(
                "<policy {first}><allow own='a.b'/></policy>\
                 <policy {second}><deny own='a.b'/></policy>"
            )
        };
        for (allow, deny, expected) in [
            ("context='default'", "context='default'", Some(Relation::DependsOnOrder)),
            ("context='mandatory'", "context='default'", Some(Relation::Lifted)),
            ("context='mandatory'", "user='a'", Some(Relation::Lifted)),
            ("context='default'", "user='a'", None),
            ("context='default'", "context='mandatory'", None),
            // The usual exception for one user is not an accident.
            ("user='a'", "context='default'", None),
            ("user='a'", "user='b'", None),
            ("user='a'", "user='a'", Some(Relation::DependsOnOrder)),
            ("group='a'", "user='a'", None),
            ("at_console='true'", "at_console='false'", None),
            // The user may be at the console, and then this allow comes last.
            ("at_console='true'", "user='a'", Some(Relation::Lifted)),
            ("at_console='false'", "group='a'", Some(Relation::Lifted)),
            ("at_console='true'", "context='default'", None),
        ] {
            assert_eq!(relation(&text(allow, deny)), expected, "{allow} / {deny}");
        }
    }

    #[test]
    fn limits() {
        let read = |rules: Vec<String>| {
            let text = format!(
                "<busconfig><policy context='default'>{}</policy></busconfig>",
                rules.concat()
            );
            let mut denies = Denies::new();
            walk(&text, &mut |step| {
                if let Step::Rule(rule) = step {
                    denies.add(&rule, Place::new(0, rule.tag.line), 0);
                }
            });
            denies.skipped.map(|(_, count)| count)
        };
        let deny = String::from("<deny own='a.b'/>");
        assert_eq!(read(std::vec![deny.clone(); MAX_DENIES]), None);
        assert_eq!(read(std::vec![deny; MAX_DENIES + 2]), Some(2));
        assert_eq!(read(std::vec![String::from("<deny own='*'/>"); MAX_DENIES + 1]), None);

        let six = "<deny send_destination='a.b' send_interface='a.b' send_member='M' \
                   send_path='/' send_type='method_call' eavesdrop='false'";
        assert_eq!(read(std::vec![format!("{six} log='true'/>")]), None);
        assert_eq!(read(std::vec![format!("{six} max_fds='0'/>")]), Some(1));
    }
}
