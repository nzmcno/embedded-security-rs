//! Who can log in, and what they can forward.
//!
//! These findings depend on several keywords. They are computed for the global
//! values and again for each `Match` block.

use crate::finding::{FindingKind, Severity};
use crate::keyword::Keyword;
use crate::settings::{both, State, View};
use crate::value::method::{
    BY_PASSWORD, GSSAPI, HOSTBASED, KEYBOARD, NONE, PASSWORD, PUBLIC_KEY,
};
use crate::value::{Forward, Gateway, Methods, Rhosts, Root, Value};

/// A finding before its place in the text is known. Line 0 stands for a default.
#[derive(Clone, Copy)]
pub(crate) struct Fact {
    pub severity: Severity,
    pub kind: FindingKind,
    pub line: u32,
    pub count: u32,
}

const fn fact(severity: Severity, kind: FindingKind, line: u32) -> Fact {
    Fact {
        severity,
        kind,
        line,
        count: 1,
    }
}

/// Reports what the values of a view allow.
pub(crate) fn judge(view: &View<'_>, sink: &mut dyn FnMut(Fact)) {
    let access = Access::new(view);
    access.passwords(sink);
    access.root(sink);
    access.other_logins(sink);
    forwarding(view, sink);
}

struct Access<'v> {
    view: &'v View<'v>,
    password: State<bool>,
    keyboard: State<bool>,
    /// An older version would not have keyboard-interactive off.
    old_name: bool,
    pam: State<bool>,
    methods: Methods,
    methods_line: u32,
    /// Methods that are on.
    certain: u8,
    /// Methods that are on or unknown.
    possible: u8,
}

impl<'v> Access<'v> {
    fn new(view: &'v View<'v>) -> Self {
        let password = view.flag(Keyword::PasswordAuthentication);
        let (keyboard, old_name) = view.keyboard();
        let pam = view.flag(Keyword::UsePam);
        let empty = view.flag(Keyword::PermitEmptyPasswords);
        // Without GSSAPI support, `sshd -T` does not print it.
        let gssapi = view.flag(Keyword::GssapiAuthentication).value == Some(true);

        let (mut certain, mut possible) = (0, 0);
        for (method, state) in [
            (NONE, both(empty.value, password.value)),
            (PUBLIC_KEY, view.flag(Keyword::PubkeyAuthentication).value),
            (PASSWORD, password.value),
            (KEYBOARD, both(keyboard.value, pam.value)),
            (HOSTBASED, view.flag(Keyword::HostbasedAuthentication).value),
            (GSSAPI, Some(gssapi)),
        ] {
            if state == Some(true) {
                certain |= method;
            }
            if state != Some(false) {
                possible |= method;
            }
        }
        let (methods, methods_line) = view.methods();
        Self {
            view,
            password,
            keyboard,
            old_name,
            pam,
            methods,
            methods_line,
            certain,
            possible,
        }
    }

    /// A password alone is certainly enough.
    fn password_passes(&self) -> bool {
        self.methods.passes(self.certain & BY_PASSWORD)
    }

    /// A password alone may be enough.
    fn password_may_pass(&self) -> bool {
        self.methods.passes(self.possible & BY_PASSWORD)
    }

    fn passwords(&self, sink: &mut dyn FnMut(Fact)) {
        if self.password_passes() {
            sink(if self.password.value == Some(true) {
                fact(Severity::Medium, FindingKind::PasswordLogin, self.password.line)
            } else {
                let line = self.keyboard.line;
                fact(Severity::Medium, FindingKind::KbdInteractivePassword, line)
            });
        } else if self.password_may_pass() {
            self.unknown_passwords(sink);
        } else if self.certain & (PASSWORD | KEYBOARD) != 0
            && self.methods.uses(self.certain & (PASSWORD | KEYBOARD))
        {
            let kind = FindingKind::PasswordSecondFactor;
            sink(fact(Severity::Info, kind, self.methods_line));
        }

        // Only if keyboard-interactive could then let somebody in.
        let with_keyboard = (self.possible | KEYBOARD) & BY_PASSWORD;
        if self.old_name
            && self.pam.value != Some(false)
            && self.methods.uses(KEYBOARD)
            && self.methods.passes(with_keyboard)
        {
            // Without a version it is not known whether this applies.
            let severity = if self.view.context.version.is_some() {
                Severity::Medium
            } else {
                Severity::Low
            };
            let kind = FindingKind::KbdInteractiveOldName;
            sink(fact(severity, kind, self.keyboard.line));
        }
    }

    /// Names what has to be known to judge passwords.
    fn unknown_passwords(&self, sink: &mut dyn FnMut(Fact)) {
        let unknown = |keyword| fact(Severity::Medium, FindingKind::ValueUnknown(keyword), 0);
        if self.password.value.is_none() && !self.password.is_given && self.methods.uses(PASSWORD) {
            sink(unknown(Keyword::PasswordAuthentication));
        }
        if self.possible & KEYBOARD == 0 || !self.methods.uses(KEYBOARD) {
            return;
        }
        if !self.keyboard.is_given && self.keyboard.value.is_none() {
            sink(unknown(Keyword::KbdInteractiveAuthentication));
        } else if self.keyboard.value == Some(true) && self.pam.value.is_none() {
            let kind = FindingKind::KbdInteractiveUnclear;
            sink(fact(Severity::Medium, kind, self.keyboard.line));
        }
    }

    fn root(&self, sink: &mut dyn FnMut(Fact)) {
        let state = self.view.state(Keyword::PermitRootLogin);
        let line = state.line;
        match state.value {
            None => {
                let kind = FindingKind::ValueUnknown(Keyword::PermitRootLogin);
                sink(fact(Severity::Medium, kind, 0));
            }
            Some(Value::Root(Root::Yes)) => sink(if self.password_passes() {
                fact(Severity::High, FindingKind::RootPassword, line)
            } else {
                fact(Severity::Medium, FindingKind::RootLogin, line)
            }),
            Some(Value::Root(Root::ProhibitPassword | Root::WithoutPassword)) => {
                self.root_before_7_1(state.value, line, sink);
            }
            // Strict, or a value with a finding of its own.
            Some(_) => {}
        }
    }

    /// Before 7.0 `without-password` banned the method `password` only. In 7.0
    /// a comparison was wrong, and it banned nothing (release notes of 7.1).
    fn root_before_7_1(&self, value: Option<Value>, line: u32, sink: &mut dyn FnMut(Fact)) {
        let context = &self.view.context;
        let allowed = if context.is_before(7, 0) { KEYBOARD | NONE } else { BY_PASSWORD };
        if context.is_before(7, 1) && self.methods.passes(self.certain & allowed) {
            sink(fact(Severity::High, FindingKind::RootPassword, line));
            return;
        }
        // `prohibit-password` came with 7.0, and `DisableForwarding` with 7.4.
        // `sshd -T` printed the old name for a long time.
        let may_be_old = value == Some(Value::Root(Root::WithoutPassword))
            && !context.is_since(7, 1)
            && self.view.get(Keyword::DisableForwarding).is_none();
        if may_be_old && self.methods.passes(self.possible & allowed) {
            sink(fact(Severity::Low, FindingKind::RootOldVersion, line));
        }
    }

    fn other_logins(&self, sink: &mut dyn FnMut(Fact)) {
        let empty = self.view.flag(Keyword::PermitEmptyPasswords);
        if empty.value == Some(true) {
            let severity = if self.password_may_pass() {
                Severity::High
            } else {
                Severity::Low
            };
            sink(fact(severity, FindingKind::EmptyPasswords, empty.line));
        }

        let hostbased = self.view.flag(Keyword::HostbasedAuthentication);
        if hostbased.value == Some(true) {
            let severity = if self.methods.passes(HOSTBASED) {
                Severity::Medium
            } else {
                Severity::Low
            };
            sink(fact(severity, FindingKind::HostbasedLogin, hostbased.line));
        }
        let rhosts = self.view.state(Keyword::IgnoreRhosts);
        let severity = match (rhosts.value, hostbased.value) {
            (Some(Value::Rhosts(Rhosts::Used | Rhosts::ShostsOnly)), Some(false)) => {
                Some(Severity::Info)
            }
            (Some(Value::Rhosts(Rhosts::ShostsOnly)), _) => Some(Severity::Low),
            (Some(Value::Rhosts(Rhosts::Used)), _) => Some(Severity::Medium),
            _ => None,
        };
        if let Some(severity) = severity {
            sink(fact(severity, FindingKind::RhostsUsed, rhosts.line));
        }

        if !self.methods.passes(self.possible) {
            sink(fact(Severity::High, FindingKind::NoLoginPossible, self.methods_line));
        }
    }
}

fn forwarding(view: &View<'_>, sink: &mut dyn FnMut(Fact)) {
    let agent = view.flag(Keyword::AllowAgentForwarding);
    if view.flag(Keyword::DisableForwarding).value == Some(true) {
        // Up to 9.9 it missed the agent.
        if agent.value == Some(true) && !view.context.is_since(10, 0) {
            sink(fact(Severity::Info, FindingKind::ForwardingOn, agent.line));
        }
        return;
    }
    let tcp = view.state(Keyword::AllowTcpForwarding);
    let streams = view.state(Keyword::AllowStreamLocalForwarding);
    let is_on = |state: State<Value>| {
        matches!(state.value, Some(Value::Forward(value)) if value != Forward::No)
    };
    let count = u32::from(is_on(tcp)) + u32::from(is_on(streams));
    let count = count + u32::from(agent.value == Some(true));
    if count > 0 {
        let line = if is_on(tcp) {
            tcp.line
        } else if is_on(streams) {
            streams.line
        } else {
            agent.line
        };
        let forwarding = fact(Severity::Info, FindingKind::ForwardingOn, line);
        sink(Fact { count, ..forwarding });
    }

    let gateway = view.state(Keyword::GatewayPorts);
    let severity = match gateway.value {
        Some(Value::Gateway(Gateway::Yes)) => Severity::Medium,
        Some(Value::Gateway(Gateway::ClientSpecified)) => Severity::Low,
        _ => return,
    };
    // It concerns ports that a client opens on the server.
    if !matches!(tcp.value, Some(Value::Forward(Forward::No | Forward::Local))) {
        sink(fact(severity, FindingKind::GatewayPorts, gateway.line));
    }
}
