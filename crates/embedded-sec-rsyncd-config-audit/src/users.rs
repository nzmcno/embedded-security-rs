//! Rules for logins, `auth users`.

use crate::text::{matches, Split, Text};
use crate::MAX_LIST_ENTRIES;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Access {
    /// As the module says.
    Module,
    Deny,
    ReadOnly,
    ReadWrite,
    /// Not a documented word. Judged like `ReadWrite`.
    Unclear,
}

/// One rule. It has no `Debug` because of the name.
#[derive(Clone, Copy)]
pub(crate) struct Rule<'a> {
    pub(crate) name: Text<'a>,
    pub(crate) is_group: bool,
    pub(crate) access: Access,
}

impl<'a> Rule<'a> {
    fn read(entry: Text<'a>) -> Self {
        let (name, access) = match entry.split_once(b':') {
            None => (entry, Access::Module),
            Some((name, word)) => {
                let word = word.trim();
                let access = if word.is("deny") {
                    Access::Deny
                } else if word.is("ro") {
                    Access::ReadOnly
                } else if word.is("rw") {
                    Access::ReadWrite
                } else {
                    Access::Unclear
                };
                (name.trim(), access)
            }
        };
        let is_group = name.first() == Some(b'@');
        Self {
            name: if is_group { name.without_first() } else { name },
            is_group,
            access,
        }
    }

    /// Whether every user name fits.
    fn is_everybody(self) -> bool {
        !self.is_group && !self.name.is_blank() && self.name.bytes().all(|byte| byte == b'*')
    }

    /// Whether the rule names one user.
    pub(crate) fn is_one_user(self) -> bool {
        let has_pattern = self.name.bytes().any(|byte| matches!(byte, b'*' | b'?' | b'['));
        !self.is_group && !self.name.is_blank() && !has_pattern
    }

    /// Whether the rule needs rsync 3.1.0.
    pub(crate) fn is_extended(self) -> bool {
        self.is_group || self.access != Access::Module
    }
}

/// The rules that are read, in their order.
pub(crate) fn rules(list: Text<'_>) -> impl Iterator<Item = Rule<'_>> {
    list.entries().take(MAX_LIST_ENTRIES).map(Rule::read)
}

/// Whether a version without the fix for CVE-2026-70463 reads the rules in another
/// way: the list starts with a comma, but such a version splits at blanks too.
fn has_split_names(list: Text<'_>) -> bool {
    list.trim().first() == Some(b',')
        && list
            .words(Split::Commas)
            .take(MAX_LIST_ENTRIES)
            .any(|entry| entry.words(Split::Blanks).nth(1).is_some())
}

/// What the rules of a module mean together.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Users {
    /// Somebody can log in.
    pub(crate) is_open: bool,
    /// Somebody can write.
    pub(crate) can_write: bool,
    /// Somebody can write although the module is read only.
    pub(crate) is_override: bool,
    /// Every name of the secrets file can log in.
    pub(crate) is_wildcard: bool,
    /// A restriction stands behind a rule for everybody.
    pub(crate) is_unreached: bool,
    /// The version may split names at blanks.
    pub(crate) is_split: bool,
}

impl Users {
    /// `None` if there is no rule, so that nobody is asked for a password. `is_old`
    /// means that the version may split names at blanks. Then both ways of reading
    /// count.
    pub(crate) fn read(list: Text<'_>, is_read_only: bool, is_old: bool) -> Option<Self> {
        let users = Self::of(rules(list), is_read_only)?;
        if !is_old || !has_split_names(list) {
            return Some(users);
        }
        let parts = list.words(Split::BlanksAndCommas).take(MAX_LIST_ENTRIES);
        let split = Self::of(parts.map(Rule::read), is_read_only)?;
        Some(Self {
            is_open: users.is_open || split.is_open,
            can_write: users.can_write || split.can_write,
            is_override: users.is_override || split.is_override,
            is_wildcard: users.is_wildcard || split.is_wildcard,
            is_unreached: users.is_unreached || split.is_unreached,
            is_split: true,
        })
    }

    fn of<'a>(rules: impl Iterator<Item = Rule<'a>>, is_read_only: bool) -> Option<Self> {
        let mut users = Self::default();
        let mut has_rules = false;
        let mut is_decided = false;
        for rule in rules {
            has_rules = true;
            if is_decided {
                users.is_unreached |= matches!(rule.access, Access::Deny | Access::ReadOnly);
                continue;
            }
            is_decided = rule.is_everybody();
            if rule.access == Access::Deny {
                continue;
            }
            let can_write = match rule.access {
                Access::Module => !is_read_only,
                Access::Deny | Access::ReadOnly => false,
                Access::ReadWrite | Access::Unclear => true,
            };
            users.is_open = true;
            users.can_write |= can_write;
            users.is_override |= can_write && is_read_only;
            users.is_wildcard |= is_decided;
        }
        has_rules.then_some(users)
    }
}

/// Whether the rules let a name in. `None` if this cannot be told, because a rule
/// for a group or an unusual pattern comes first.
pub(crate) fn lets_in(list: Text<'_>, name: Text<'_>) -> Option<bool> {
    for rule in rules(list) {
        if rule.is_group {
            return None;
        }
        if matches(rule.name, name)? {
            return Some(rule.access != Access::Deny);
        }
    }
    Some(false)
}

/// Whether the rules have a group with this name. `None` if this cannot be told.
pub(crate) fn has_group(list: Text<'_>, name: Text<'_>) -> Option<bool> {
    for rule in rules(list).filter(|rule| rule.is_group) {
        if matches(rule.name, name)? {
            return Some(true);
        }
    }
    Some(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(text: &str) -> Text<'_> {
        Text::new(text.as_bytes())
    }

    #[test]
    fn no_rules() {
        assert_eq!(Users::read(text(""), true, false), None);
        assert_eq!(Users::read(text(" , ,"), true, true), None);
    }

    #[test]
    fn old_versions_split_names() {
        // Read as `a`, `b:deny`: the user `a` gets in.
        let list = text(", a b:deny");
        assert!(has_split_names(list));
        assert_eq!(Users::read(list, false, false), Some(Users::default()));
        let open = Users {
            is_open: true,
            can_write: true,
            is_split: true,
            ..Users::default()
        };
        assert_eq!(Users::read(list, false, true), Some(open));
        assert!(has_split_names(text(",ann : ro")));
        assert!(!has_split_names(text(", ann:ro , bob")));
        assert!(!has_split_names(text("ann, b c")));
    }

    #[test]
    fn meaning_of_rules() {
        let none = Users::default();
        let open = Users {
            is_open: true,
            ..none
        };
        let write = Users {
            can_write: true,
            ..open
        };
        for (list, is_read_only, expected) in [
            ("ann", true, open),
            ("ann", false, write),
            ("ann:ro @staff:ro", false, open),
            ("ann:deny", false, none),
            (
                "ann, bob:rw",
                true,
                Users {
                    is_override: true,
                    ..write
                },
            ),
            (
                "ann:rx",
                true,
                Users {
                    is_override: true,
                    ..write
                },
            ),
            (
                "*",
                true,
                Users {
                    is_wildcard: true,
                    ..open
                },
            ),
            (
                "* bob:rw eve:deny",
                true,
                Users {
                    is_wildcard: true,
                    is_unreached: true,
                    ..open
                },
            ),
            ("ann *:deny bob", false, write),
            (", ann : ro , b c:ro", false, open),
        ] {
            let users = Users::read(text(list), is_read_only, false);
            assert_eq!(users, Some(expected), "{list}");
        }
    }

    #[test]
    fn first_rule_counts() {
        assert_eq!(lets_in(text("ann bob"), text("bob")), Some(true));
        assert_eq!(lets_in(text("ann bob"), text("eve")), Some(false));
        assert_eq!(lets_in(text("eve:deny *"), text("eve")), Some(false));
        assert_eq!(lets_in(text("eve:deny *"), text("bob")), Some(true));
        assert_eq!(lets_in(text("ann @staff"), text("ann")), Some(true));
        assert_eq!(lets_in(text("ann @staff"), text("bob")), None);
        assert_eq!(lets_in(text("[ab]"), text("a")), None);
        assert_eq!(has_group(text("ann @staff"), text("staff")), Some(true));
        assert_eq!(has_group(text("staff"), text("staff")), Some(false));
    }

    #[test]
    fn kinds_of_rules() {
        let first = |list: &'static str| rules(text(list)).next();
        assert!(first("ann").is_some_and(|rule| rule.is_one_user() && !rule.is_extended()));
        assert!(first("a*").is_some_and(|rule| !rule.is_one_user()));
        assert!(first("@ann").is_some_and(|rule| !rule.is_one_user() && rule.is_extended()));
        assert!(first("ann:ro").is_some_and(|rule| rule.is_one_user() && rule.is_extended()));
    }
}
