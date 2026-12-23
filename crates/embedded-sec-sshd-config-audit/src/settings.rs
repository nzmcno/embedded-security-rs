//! The values that apply to a connection.

use crate::keyword::{Keyword, COUNT};
use crate::value::{Forward, Gateway, Log, Methods, Rhosts, Root, Value};
use crate::{Input, OpenSshVersion};

/// A value and its line. Line 0 stands for a default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Setting {
    pub value: Value,
    pub line: u32,
}

/// The first value of each keyword in one part of the text.
pub(crate) struct Layer {
    settings: [Option<Setting>; COUNT],
}

impl Layer {
    pub const fn new() -> Self {
        Self {
            settings: [None; COUNT],
        }
    }

    pub fn get(&self, keyword: Keyword) -> Option<Setting> {
        self.settings.get(keyword as usize).copied().flatten()
    }

    /// Keeps the setting if the keyword has none yet.
    pub fn set_first(&mut self, keyword: Keyword, setting: Setting) {
        if let Some(slot) = self.settings.get_mut(keyword as usize) {
            slot.get_or_insert(setting);
        }
    }

    pub fn has_line(&self, line: u32) -> bool {
        self.settings.iter().flatten().any(|setting| setting.line == line)
    }

    /// The first line after `line` that sets a judged keyword.
    pub fn first_line_after(&self, line: u32) -> Option<u32> {
        let lines = self.settings.iter().flatten().map(|setting| setting.line);
        lines.filter(|other| *other > line).min()
    }
}

/// What the caller said about the text.
#[derive(Clone, Copy)]
pub(crate) struct Context {
    pub input: Input,
    pub version: Option<OpenSshVersion>,
}

impl Context {
    /// The version, if its defaults are known.
    pub fn compared_version(&self) -> Option<OpenSshVersion> {
        let known = OpenSshVersion::OLDEST_COMPARED..=OpenSshVersion::NEWEST_COMPARED;
        self.version.filter(|version| known.contains(version))
    }

    pub fn is_before(&self, major: u8, minor: u8) -> bool {
        self.version.is_some_and(|version| version < OpenSshVersion::new(major, minor))
    }

    pub fn is_since(&self, major: u8, minor: u8) -> bool {
        self.version.is_some_and(|version| version >= OpenSshVersion::new(major, minor))
    }

    /// The upstream default. `None` if it is unknown.
    fn default_of(&self, keyword: Keyword) -> Option<Value> {
        if self.input == Input::Effective {
            return None;
        }
        Some(match keyword {
            // These changed or matter too much to be assumed.
            Keyword::PermitRootLogin => {
                if self.compared_version()? < OpenSshVersion::new(7, 0) {
                    Value::Root(Root::Yes)
                } else {
                    Value::Root(Root::ProhibitPassword)
                }
            }
            Keyword::PasswordAuthentication => {
                self.compared_version()?;
                Value::Flag(true)
            }
            Keyword::UsePam => {
                self.compared_version()?;
                Value::Flag(false)
            }
            // The same in all compared versions.
            Keyword::PubkeyAuthentication
            | Keyword::StrictModes
            | Keyword::AllowAgentForwarding => Value::Flag(true),
            Keyword::PermitEmptyPasswords
            | Keyword::HostbasedAuthentication
            | Keyword::GssapiAuthentication
            | Keyword::PermitUserEnvironment
            | Keyword::X11Forwarding
            | Keyword::PermitTunnel
            | Keyword::DisableForwarding => Value::Flag(false),
            Keyword::IgnoreRhosts => Value::Rhosts(Rhosts::Ignored),
            Keyword::AllowTcpForwarding | Keyword::AllowStreamLocalForwarding => {
                Value::Forward(Forward::Yes)
            }
            Keyword::GatewayPorts => Value::Gateway(Gateway::No),
            Keyword::MaxAuthTries => Value::Number(6),
            Keyword::LoginGraceTime => Value::Number(120),
            Keyword::LogLevel => Value::Log(Log::Normal),
            Keyword::AuthenticationMethods => Value::Methods(Methods::ANY),
            _ => return None,
        })
    }
}

/// Keywords whose upstream default was the same in all compared versions. They
/// are only counted if they are missing.
pub(crate) const STEADY: [Keyword; 16] = [
    Keyword::PubkeyAuthentication,
    Keyword::PermitEmptyPasswords,
    Keyword::HostbasedAuthentication,
    Keyword::IgnoreRhosts,
    Keyword::StrictModes,
    Keyword::PermitUserEnvironment,
    Keyword::X11Forwarding,
    Keyword::AllowTcpForwarding,
    Keyword::AllowStreamLocalForwarding,
    Keyword::AllowAgentForwarding,
    Keyword::GatewayPorts,
    Keyword::PermitTunnel,
    Keyword::DisableForwarding,
    Keyword::MaxAuthTries,
    Keyword::LoginGraceTime,
    Keyword::LogLevel,
];

/// What applies to a keyword.
#[derive(Clone, Copy)]
pub(crate) struct State<T> {
    /// `None` if it is unknown.
    pub value: Option<T>,
    /// 0 for a default.
    pub line: u32,
    /// The text has the keyword.
    pub is_given: bool,
}

impl<T> State<T> {
    fn map<U>(self, convert: impl FnOnce(T) -> Option<U>) -> State<U> {
        State {
            value: self.value.and_then(convert),
            line: self.line,
            is_given: self.is_given,
        }
    }
}

/// The parts of the text that apply to a connection, the strongest first.
pub(crate) struct View<'a> {
    pub layers: [Option<&'a Layer>; 3],
    pub context: Context,
}

impl View<'_> {
    pub fn get(&self, keyword: Keyword) -> Option<Setting> {
        self.layers.iter().flatten().find_map(|layer| layer.get(keyword))
    }

    pub fn state(&self, keyword: Keyword) -> State<Value> {
        match self.get(keyword) {
            Some(setting) => given(setting),
            None => State {
                value: self.context.default_of(keyword),
                line: 0,
                is_given: false,
            },
        }
    }

    pub fn flag(&self, keyword: Keyword) -> State<bool> {
        self.state(keyword).map(|value| match value {
            Value::Flag(flag) => Some(flag),
            _ => None,
        })
    }

    /// Whether keyboard-interactive is on, and whether an older version than
    /// 8.7 would see it differently.
    pub fn keyboard(&self) -> (State<bool>, bool) {
        const NAMES: [Keyword; 2] = [
            Keyword::KbdInteractiveAuthentication,
            Keyword::ChallengeResponseAuthentication,
        ];
        let as_flag = |value| match value {
            Value::Flag(flag) => Some(flag),
            _ => None,
        };
        if self.context.input == Input::Effective {
            // Up to 8.6 both are printed, and both must be on.
            let (own, other) = (self.get(NAMES[0]), self.get(NAMES[1]));
            let mut state = own.or(other).map_or(UNKNOWN, given).map(as_flag);
            if let Some(other) = other {
                state.value = both(state.value, as_flag(other.value));
            }
            return (state, false);
        }

        // From 8.7 on the two are one keyword.
        let first = self.layers.iter().flatten().find_map(|layer| {
            let settings = NAMES.iter().filter_map(|name| layer.get(*name));
            settings.min_by_key(|setting| setting.line)
        });
        let state = first.map_or(UNKNOWN, given).map(as_flag);

        // Before, the second one decided, with "on" as its default, and replaced
        // the global value of the first. Only a value of the first in a `Match`
        // block could switch the method off for a connection.
        let or_on = |setting: Option<Setting>| match setting {
            Some(setting) => as_flag(setting.value),
            None => Some(true),
        };
        let [block, all, _] = self.layers;
        let in_match = [block, all].into_iter().flatten().find_map(|layer| layer.get(NAMES[0]));
        let old = both(or_on(in_match), or_on(self.get(NAMES[1])));

        let is_old_version = self.context.is_before(8, 7);
        let differs = state.value == Some(false)
            && old == Some(true)
            && (is_old_version || self.context.version.is_none());
        let is_known = state.is_given || self.context.compared_version().is_some();
        let value = match (is_known, is_old_version) {
            (false, _) => None,
            (true, true) => old,
            (true, false) if state.is_given => state.value,
            (true, false) => Some(true),
        };
        (State { value, ..state }, differs)
    }

    /// `AuthenticationMethods`. A value that cannot be read counts as `any`; it
    /// has a finding of its own. Older versions do not print an empty one.
    pub fn methods(&self) -> (Methods, u32) {
        match self.get(Keyword::AuthenticationMethods) {
            Some(Setting {
                value: Value::Methods(methods),
                line,
            }) => (methods, line),
            _ => (Methods::ANY, 0),
        }
    }
}

const UNKNOWN: State<Value> = State {
    value: None,
    line: 0,
    is_given: false,
};

fn given(setting: Setting) -> State<Value> {
    State {
        value: Some(setting.value),
        line: setting.line,
        is_given: true,
    }
}

/// Whether both are on.
pub(crate) fn both(one: Option<bool>, other: Option<bool>) -> Option<bool> {
    match (one, other) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keyboard(
        version: Option<(u8, u8)>,
        own: Option<(bool, u32)>,
        other: Option<(bool, u32)>,
    ) -> (Option<bool>, u32, bool) {
        let mut layer = Layer::new();
        for (keyword, setting) in [
            (Keyword::KbdInteractiveAuthentication, own),
            (Keyword::ChallengeResponseAuthentication, other),
        ] {
            if let Some((flag, line)) = setting {
                let value = Value::Flag(flag);
                layer.set_first(keyword, Setting { value, line });
            }
        }
        let version = version.map(|(major, minor)| OpenSshVersion::new(major, minor));
        let context = Context {
            input: Input::File,
            version,
        };
        let layers = [None, None, Some(&layer)];
        let (state, differs) = View { layers, context }.keyboard();
        (state.value, state.line, differs)
    }

    #[test]
    fn keyboard_interactive_by_version() {
        let (new, old) = (Some((8, 7)), Some((8, 6)));
        assert_eq!(keyboard(new, None, None), (Some(true), 0, false));
        assert_eq!(keyboard(old, None, None), (Some(true), 0, false));
        assert_eq!(keyboard(None, None, None), (None, 0, false));

        let off = Some((false, 2));
        assert_eq!(keyboard(new, off, None), (Some(false), 2, false));
        assert_eq!(keyboard(old, off, None), (Some(true), 2, true));
        assert_eq!(keyboard(None, off, None), (Some(false), 2, true));
        for version in [new, old, None] {
            assert_eq!(keyboard(version, None, off), (Some(false), 2, false));
            assert_eq!(keyboard(version, off, Some((false, 3))), (Some(false), 2, false));
        }

        // The first counts from 8.7 on, the second name decides before.
        let on = Some((true, 3));
        assert_eq!(keyboard(new, off, on), (Some(false), 2, false));
        assert_eq!(keyboard(old, off, on), (Some(true), 2, true));
        assert_eq!(keyboard(new, on, off), (Some(false), 2, false));
        assert_eq!(keyboard(old, on, off), (Some(false), 2, false));
        let on = Some((true, 1));
        assert_eq!(keyboard(new, on, off), (Some(true), 1, false));
        assert_eq!(keyboard(old, on, off), (Some(false), 1, false));
    }

    #[test]
    fn keyboard_interactive_in_a_block() {
        let layer = |keyword, flag, line| {
            let mut layer = Layer::new();
            let value = Value::Flag(flag);
            layer.set_first(keyword, Setting { value, line });
            layer
        };
        let value = |block: &Layer, global: &Layer| {
            let context = Context {
                input: Input::File,
                version: Some(OpenSshVersion::new(8, 6)),
            };
            let layers = [Some(block), None, Some(global)];
            View { layers, context }.keyboard().0.value
        };
        // A block can switch it off, but not on against the other keyword.
        let global = layer(Keyword::KbdInteractiveAuthentication, false, 1);
        let block = layer(Keyword::KbdInteractiveAuthentication, false, 3);
        assert_eq!(value(&block, &global), Some(false));
        let global = layer(Keyword::ChallengeResponseAuthentication, false, 1);
        let block = layer(Keyword::KbdInteractiveAuthentication, true, 3);
        assert_eq!(value(&block, &global), Some(false));
        assert_eq!(value(&block, &Layer::new()), Some(true));
    }

    #[test]
    fn three_states() {
        let (yes, no) = (Some(true), Some(false));
        assert_eq!((both(yes, None), both(no, None)), (None, no));
        assert_eq!((both(yes, no), both(yes, yes)), (no, yes));
    }

    #[test]
    fn layers() {
        let setting = |line| Setting {
            value: Value::Opaque,
            line,
        };
        let mut layer = Layer::new();
        layer.set_first(Keyword::Port, setting(4));
        layer.set_first(Keyword::Port, setting(9));
        layer.set_first(Keyword::Ciphers, setting(7));
        assert_eq!(layer.get(Keyword::Port), Some(setting(4)));
        assert!(layer.has_line(7) && !layer.has_line(9));
        assert_eq!(layer.first_line_after(3), Some(4));
        assert_eq!(layer.first_line_after(4), Some(7));
        assert_eq!(layer.first_line_after(7), None);
    }
}
