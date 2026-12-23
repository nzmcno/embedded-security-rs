//! The control field: what each result of a module does to the stack.

use crate::text::{Bytes, Word};

/// Results that a module can return.
const CODES: usize = 32;

pub(crate) const SUCCESS: u8 = 0;
pub(crate) const PERM_DENIED: u8 = 6;
pub(crate) const AUTH_ERR: u8 = 7;
pub(crate) const NEW_AUTHTOK_REQD: u8 = 12;
pub(crate) const ACCT_EXPIRED: u8 = 13;
pub(crate) const IGNORE: u8 = 25;
pub(crate) const MODULE_UNKNOWN: u8 = 28;
pub(crate) const INCOMPLETE: u8 = 31;

/// Names in control lists, by the number of the result. The last one stands for all
/// that are not set.
const NAMES: [&str; CODES + 1] = [
    "success",
    "open_err",
    "symbol_err",
    "service_err",
    "system_err",
    "buf_err",
    "perm_denied",
    "auth_err",
    "cred_insufficient",
    "authinfo_unavail",
    "user_unknown",
    "maxtries",
    "new_authtok_reqd",
    "acct_expired",
    "session_err",
    "cred_unavail",
    "cred_expired",
    "cred_err",
    "no_module_data",
    "conv_err",
    "authtok_err",
    "authtok_recover_err",
    "authtok_lock_busy",
    "authtok_disable_aging",
    "try_again",
    "ignore",
    "abort",
    "authtok_expired",
    "module_unknown",
    "bad_item",
    "conv_again",
    "incomplete",
    "default",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Ignore,
    Ok,
    Done,
    Bad,
    Die,
    Reset,
    /// Skips so many entries. 255 stands for all larger numbers, too; a stack is
    /// shorter than that.
    Jump(u8),
}

/// The action for each result.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Actions([Action; CODES]);

impl Actions {
    /// Every result counts as a failure.
    pub(crate) const BAD: Self = Self([Action::Bad; CODES]);

    const fn new(success: Action, ignore: Action, other: Action) -> Self {
        let mut actions = [other; CODES];
        actions[SUCCESS as usize] = success;
        actions[NEW_AUTHTOK_REQD as usize] = success;
        actions[IGNORE as usize] = ignore;
        Self(actions)
    }

    pub(crate) fn get(&self, code: u8) -> Action {
        self.0
            .get(usize::from(code))
            .copied()
            .unwrap_or(Action::Bad)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Control {
    Rule(Actions),
    Include,
    Substack,
    /// Not readable or missing. Linux-PAM takes [`Actions::BAD`].
    Unknown,
}

impl Control {
    pub(crate) fn read(word: Option<Word<'_>>) -> Self {
        let Some(word) = word else {
            return Self::Unknown;
        };
        let ignore = Action::Ignore;
        if word.is_ignoring_case("required") {
            Self::Rule(Actions::new(Action::Ok, ignore, Action::Bad))
        } else if word.is_ignoring_case("requisite") {
            Self::Rule(Actions::new(Action::Ok, ignore, Action::Die))
        } else if word.is_ignoring_case("optional") {
            Self::Rule(Actions::new(Action::Ok, ignore, ignore))
        } else if word.is_ignoring_case("sufficient") {
            Self::Rule(Actions::new(Action::Done, ignore, ignore))
        } else if word.is_ignoring_case("include") {
            Self::Include
        } else if word.is_ignoring_case("substack") {
            Self::Substack
        } else {
            list(word.bytes()).map_or(Self::Unknown, Self::Rule)
        }
    }

    /// The actions of the line, if it is not an include.
    pub(crate) const fn actions(self) -> Actions {
        match self {
            Self::Rule(actions) => actions,
            Self::Include | Self::Substack | Self::Unknown => Actions::BAD,
        }
    }
}

/// Reads `value=action` pairs. An empty list says nothing about success, so it is as
/// useless as an unreadable one.
fn list(mut text: Bytes<'_>) -> Option<Actions> {
    let mut actions: [Option<Action>; CODES] = [None; CODES];
    text.skip_space();
    if text.is_at_end() {
        return None;
    }
    while !text.is_at_end() {
        let code = NAMES.iter().position(|name| text.eat(name))?;
        text.skip_space();
        if !text.eat("=") {
            return None;
        }
        text.skip_space();
        let action = action(&mut text)?;
        match actions.get_mut(code) {
            Some(slot) => *slot = Some(action),
            // `default` fills only what is not set yet.
            None => {
                for slot in &mut actions {
                    *slot = slot.or(Some(action));
                }
            }
        }
        text.skip_space();
    }
    Some(Actions(
        actions.map(|action| action.unwrap_or(Action::Bad)),
    ))
}

fn action(text: &mut Bytes<'_>) -> Option<Action> {
    for (name, action) in [
        ("ignore", Action::Ignore),
        ("ok", Action::Ok),
        ("done", Action::Done),
        ("bad", Action::Bad),
        ("die", Action::Die),
        ("reset", Action::Reset),
    ] {
        if text.eat(name) {
            return Some(action);
        }
    }
    let mut value: Option<u32> = None;
    while let Some(digit @ b'0'..=b'9') = text.peek() {
        text.next();
        value = Some(
            value
                .unwrap_or(0)
                .checked_mul(10)?
                .checked_add(u32::from(digit - b'0'))?,
        );
    }
    // Linux-PAM reads a signed number and allows no 0.
    let value = value.filter(|value| (1..=0x7FFF_FFFF).contains(value))?;
    Some(Action::Jump(u8::try_from(value).unwrap_or(u8::MAX)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Rules;

    fn read(text: &str) -> Control {
        let rule = Rules::new(text.as_bytes()).next();
        Control::read(rule.and_then(|rule| rule.words().next()))
    }

    /// Actions for success, a wrong password, `ignore` and an expired password.
    fn main_actions(text: &str) -> Option<[Action; 4]> {
        match read(text) {
            Control::Rule(actions) => {
                Some([SUCCESS, AUTH_ERR, IGNORE, NEW_AUTHTOK_REQD].map(|code| actions.get(code)))
            }
            _ => None,
        }
    }

    #[test]
    fn simple_words() {
        use Action::{Bad, Die, Done, Ignore, Ok};
        assert_eq!(main_actions("Required"), Some([Ok, Bad, Ignore, Ok]));
        assert_eq!(main_actions("requisite"), Some([Ok, Die, Ignore, Ok]));
        assert_eq!(main_actions("SUFFICIENT"), Some([Done, Ignore, Ignore, Done]));
        assert_eq!(main_actions("optional"), Some([Ok, Ignore, Ignore, Ok]));
        assert!(matches!(read("include"), Control::Include));
        assert!(matches!(read("[substack]"), Control::Substack));
    }

    #[test]
    fn lists() {
        use Action::{Bad, Die, Done, Ignore, Jump, Ok, Reset};
        for (text, actions) in [
            ("[success=1 default=ignore]", [Jump(1), Ignore, Ignore, Ignore]),
            ("[ default = die success=ok ]", [Ok, Die, Die, Die]),
            // What is not set is a failure.
            ("[success=ok]", [Ok, Bad, Bad, Bad]),
            // The first `default` counts, and the last value of a name.
            ("[default=bad default=ok]", [Bad; 4]),
            ("[success=ok success=done]", [Done, Bad, Bad, Bad]),
            // Without brackets and without a space between pairs.
            ("success=okdefault=reset", [Ok, Reset, Reset, Reset]),
            ("[success=2ignore=ok]", [Jump(2), Bad, Ok, Bad]),
            ("[success=300]", [Jump(255), Bad, Bad, Bad]),
            ("[success=2147483647]", [Jump(255), Bad, Bad, Bad]),
        ] {
            assert_eq!(main_actions(text), Some(actions), "{text}");
        }
    }

    #[test]
    fn unreadable_lists() {
        for text in [
            "",
            "[]",
            "[ ]",
            "binding",
            "requried",
            "[Success=ok]",
            "[success=OK]",
            "[success]",
            "[success=]",
            "[success ok]",
            "[success=0]",
            "[success=-1]",
            "[success=2147483648]",
            "[success=99999999999]",
            "[success=ok, default=bad]",
            "[success=ok default=bad nothing=ok]",
        ] {
            assert!(matches!(read(text), Control::Unknown), "{text}");
        }
        assert!(Control::Unknown.actions() == Actions::BAD);
    }

    #[test]
    fn numbers_of_the_results() {
        for (code, name) in [
            (SUCCESS, "success"),
            (PERM_DENIED, "perm_denied"),
            (AUTH_ERR, "auth_err"),
            (NEW_AUTHTOK_REQD, "new_authtok_reqd"),
            (ACCT_EXPIRED, "acct_expired"),
            (IGNORE, "ignore"),
            (MODULE_UNKNOWN, "module_unknown"),
            (INCOMPLETE, "incomplete"),
        ] {
            assert_eq!(NAMES[usize::from(code)], name);
        }
    }
}
