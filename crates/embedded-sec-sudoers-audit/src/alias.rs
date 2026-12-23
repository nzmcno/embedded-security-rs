//! Aliases, and going through lists that contain them.
//!
//! An alias is stored as the place of its list. Whoever needs the members reads them
//! again. A stack of fixed size replaces recursion.

use crate::finding::Place;
use crate::text::{is_reserved, Cursor, Word};

/// More aliases than this are reported and not followed.
pub(crate) const MAX_ALIASES: usize = 64;
/// Aliases inside each other.
const DEPTH: usize = 16;
/// Bytes that may be read again for aliases, in one audit.
const WORK: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    User,
    Runas,
    Host,
    Command,
}

/// The keyword in front of definitions. `true` for `Cmd_Alias`, which sudo knows since
/// 1.9.0.
pub(crate) fn keyword(cursor: &mut Cursor<'_>) -> Option<(Kind, bool)> {
    let mut next = *cursor;
    let word = next.word()?;
    let found = match word.raw() {
        b"User_Alias" => (Kind::User, false),
        b"Runas_Alias" => (Kind::Runas, false),
        b"Host_Alias" => (Kind::Host, false),
        b"Cmnd_Alias" => (Kind::Command, false),
        b"Cmd_Alias" => (Kind::Command, true),
        _ => return None,
    };
    *cursor = next;
    Some(found)
}

/// `NAME =`. The cursor stands at the list then.
pub(crate) fn head<'a>(cursor: &mut Cursor<'a>, kind: Kind) -> Option<Alias<'a>> {
    cursor.skip_blanks();
    let place = cursor.place();
    let name = cursor.word()?.alias()?;
    if is_reserved(name) || !cursor.take(b'=') {
        return None;
    }
    Some(Alias {
        kind,
        name,
        place,
        list: *cursor,
    })
}

/// Something that can stand in a list and can be an alias.
pub(crate) trait Item<'a>: Copy {
    /// `None` if it cannot be read.
    fn read(cursor: &mut Cursor<'a>, kind: Kind) -> Option<Self>;
    fn alias(&self) -> Option<&'a [u8]>;
    fn is_negated(&self) -> bool;
    fn negate(&mut self);
}

/// A user, a group or a host.
#[derive(Clone, Copy)]
pub(crate) struct Member<'a> {
    pub(crate) place: Place,
    pub(crate) word: Word<'a>,
    is_negated: bool,
}

impl<'a> Item<'a> for Member<'a> {
    fn read(cursor: &mut Cursor<'a>, kind: Kind) -> Option<Self> {
        let is_negated = cursor.negation();
        cursor.skip_blanks();
        let place = cursor.place();
        let word = if kind == Kind::Host {
            cursor.host()?
        } else {
            cursor.word()?
        };
        Some(Self {
            place,
            word,
            is_negated,
        })
    }

    fn alias(&self) -> Option<&'a [u8]> {
        self.word.alias()
    }

    fn is_negated(&self) -> bool {
        self.is_negated
    }

    fn negate(&mut self) {
        self.is_negated = !self.is_negated;
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Alias<'a> {
    pub(crate) kind: Kind,
    pub(crate) name: &'a [u8],
    pub(crate) place: Place,
    /// Where its list begins.
    pub(crate) list: Cursor<'a>,
}

pub(crate) struct Aliases<'a> {
    items: [Option<Alias<'a>>; MAX_ALIASES],
    len: usize,
    /// One bit for each alias.
    used: u64,
}

impl<'a> Aliases<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            items: [None; MAX_ALIASES],
            len: 0,
            used: 0,
        }
    }

    pub(crate) fn find(&self, kind: Kind, name: &[u8]) -> Option<(usize, Alias<'a>)> {
        self.items
            .iter()
            .flatten()
            .enumerate()
            .find(|(_, alias)| alias.kind == kind && alias.name == name)
            .map(|(index, alias)| (index, *alias))
    }

    /// `false` if there is no room.
    pub(crate) fn add(&mut self, alias: Alias<'a>) -> bool {
        let Some(slot) = self.items.get_mut(self.len) else {
            return false;
        };
        *slot = Some(alias);
        self.len += 1;
        true
    }

    /// Remembers that the alias is used. `false` if it is not defined.
    pub(crate) fn note(&mut self, kind: Kind, name: &[u8]) -> bool {
        let Some((index, _)) = self.find(kind, name) else {
            return false;
        };
        self.used |= bit(index);
        true
    }

    /// Places of the aliases that nothing names.
    pub(crate) fn unused(&self) -> impl Iterator<Item = Place> + '_ {
        self.items
            .iter()
            .flatten()
            .enumerate()
            .filter(move |(index, _)| self.used & bit(*index) == 0)
            .map(|(_, alias)| alias.place)
    }
}

fn bit(index: usize) -> u64 {
    u32::try_from(index)
        .ok()
        .and_then(|index| 1_u64.checked_shl(index))
        .unwrap_or(0)
}

/// What is left to spend, and what went wrong on the way.
pub(crate) struct Work {
    left: usize,
    /// An alias that contains itself.
    pub(crate) looped: Option<Place>,
    /// Where a limit was reached first.
    pub(crate) limit: Option<Place>,
}

impl Work {
    pub(crate) const fn new() -> Self {
        Self {
            left: WORK,
            looped: None,
            limit: None,
        }
    }

    pub(crate) fn stop_at(&mut self, place: Place) {
        self.limit = self.limit.or(Some(place));
    }

    fn spend(&mut self, bytes: usize, place: Place) -> bool {
        match self.left.checked_sub(bytes) {
            Some(left) => {
                self.left = left;
                true
            }
            None => {
                self.left = 0;
                self.stop_at(place);
                false
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Level<'a> {
    cursor: Cursor<'a>,
    /// Whether an odd number of `!` stands in front of the aliases around it.
    is_negated: bool,
    alias: Option<usize>,
    is_open: bool,
}

/// Goes through a list and through the aliases in it, from the first to the last
/// member. An alias that is not defined comes out as it is.
pub(crate) struct Expansion<'a> {
    kind: Kind,
    levels: [Option<Level<'a>>; DEPTH],
    depth: usize,
    /// Only the first item of the list itself.
    is_single: bool,
}

impl<'a> Expansion<'a> {
    pub(crate) fn list(kind: Kind, cursor: Cursor<'a>) -> Self {
        let mut levels = [None; DEPTH];
        if let Some(first) = levels.first_mut() {
            *first = Some(Level {
                cursor,
                is_negated: false,
                alias: None,
                is_open: true,
            });
        }
        Self {
            kind,
            levels,
            depth: 1,
            is_single: false,
        }
    }

    pub(crate) fn single(kind: Kind, cursor: Cursor<'a>) -> Self {
        Self {
            is_single: true,
            ..Self::list(kind, cursor)
        }
    }

    pub(crate) fn next<I: Item<'a>>(
        &mut self,
        aliases: &Aliases<'a>,
        work: &mut Work,
    ) -> Option<I> {
        loop {
            let index = self.depth.checked_sub(1)?;
            let Some(Some(level)) = self.levels.get_mut(index) else {
                return None;
            };
            if !level.is_open {
                self.depth = index;
                continue;
            }
            let before = level.cursor.left();
            let Some(mut item) = I::read(&mut level.cursor, self.kind) else {
                level.is_open = false;
                continue;
            };
            level.is_open = !(self.is_single && index == 0) && level.cursor.take(b',');
            let place = level.cursor.place();
            let read = before.saturating_sub(level.cursor.left());
            if level.is_negated {
                item.negate();
            }
            if !work.spend(read, place) {
                return None;
            }
            let Some(name) = item.alias() else {
                return Some(item);
            };
            let Some((number, alias)) = aliases.find(self.kind, name) else {
                return Some(item);
            };
            let is_inside_itself = self
                .levels
                .iter()
                .take(self.depth)
                .flatten()
                .any(|level| level.alias == Some(number));
            if is_inside_itself {
                work.looped = work.looped.or(Some(alias.place));
                continue;
            }
            match self.levels.get_mut(self.depth) {
                Some(slot) => {
                    *slot = Some(Level {
                        cursor: alias.list,
                        is_negated: item.is_negated(),
                        alias: Some(number),
                        is_open: true,
                    });
                    self.depth += 1;
                }
                None => work.stop_at(place),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;
    use std::vec::Vec;

    fn define<'a>(aliases: &mut Aliases<'a>, name: &'a str, list: &'a str) {
        let added = aliases.add(Alias {
            kind: Kind::User,
            name: name.as_bytes(),
            place: Place { file: 0, line: 1 },
            list: Cursor::new(0, list.as_bytes()),
        });
        assert!(added);
    }

    fn names(aliases: &Aliases<'_>, work: &mut Work, list: &str) -> Vec<String> {
        let mut expansion = Expansion::list(Kind::User, Cursor::new(0, list.as_bytes()));
        let mut names = Vec::new();
        while let Some(member) = expansion.next::<Member<'_>>(aliases, work) {
            let mut name = String::from(if member.is_negated { "!" } else { "" });
            name.extend(member.word.bytes().map(char::from));
            names.push(name);
        }
        names
    }

    #[test]
    fn members() {
        let mut aliases = Aliases::new();
        define(&mut aliases, "A", "ann, !bob ALL");
        define(&mut aliases, "B", "A, !A, C");
        let mut work = Work::new();
        assert_eq!(
            names(&aliases, &mut work, "!B, dan = x"),
            ["!ann", "bob", "ann", "!bob", "!C", "dan"]
        );
        assert!(aliases.note(Kind::User, b"A") && !aliases.note(Kind::Host, b"A"));
        assert_eq!(aliases.unused().count(), 1);
        assert!(work.looped.is_none() && work.limit.is_none());
    }

    #[test]
    fn loops_and_depth() {
        let mut aliases = Aliases::new();
        define(&mut aliases, "A", "ann, B");
        define(&mut aliases, "B", "bob, A");
        let mut work = Work::new();
        assert_eq!(names(&aliases, &mut work, "A"), ["ann", "bob"]);
        assert!(work.looped.is_some() && work.limit.is_none());

        // Two references each: without a budget, 2 to the power of 15 members.
        let mut aliases = Aliases::new();
        let texts: Vec<(String, String)> = (0..20)
            .map(|n| (std::format!("A{n}"), std::format!("A{0}, A{0}", n + 1)))
            .collect();
        for (name, list) in &texts {
            define(&mut aliases, name, list);
        }
        let mut work = Work::new();
        assert!(names(&aliases, &mut work, "A0").is_empty());
        assert!(work.limit.is_some());
    }

    #[test]
    fn budget() {
        let mut aliases = Aliases::new();
        define(&mut aliases, "A", "ann, bob");
        let mut work = Work::new();
        work.left = 5;
        // "A" costs 1 byte, "ann," 4, and nothing is left for "bob".
        assert_eq!(names(&aliases, &mut work, "A"), ["ann"]);
        assert!(work.limit.is_some());
    }

    #[test]
    fn capacity() {
        let mut aliases = Aliases::new();
        for _ in 0..MAX_ALIASES {
            define(&mut aliases, "A", "ann");
        }
        let one_more = Alias {
            kind: Kind::User,
            name: b"A",
            place: Place { file: 0, line: 1 },
            list: Cursor::new(0, b"ann"),
        };
        assert!(!aliases.add(one_more));
        assert_eq!(aliases.unused().count(), MAX_ALIASES);
    }
}
