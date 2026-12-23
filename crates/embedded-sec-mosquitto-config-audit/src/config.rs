//! Reads `mosquitto.conf` line by line, in the order of the broker.

use crate::bridge::{self, Bridge};
use crate::finding::{Finding, FindingKind, Findings, Location, Severity, Source};
use crate::listener::{is_this_machine, Answer, Listener, Origin, Protocol, Security};
use crate::options::{find, Entry, Form, Repeat, Scope, Seen};
use crate::text::{is_valid_text, plain_number, trim, word, Lines};
use crate::Version;

const BYTE_ORDER_MARK: &[u8] = b"\xEF\xBB\xBF";
/// Largest `message_size_limit`, 2^28 - 1.
const MAX_MESSAGE: i64 = 268_435_455;

/// The listener that the next listener option belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Current {
    /// None yet. The first option creates the default listener.
    None,
    Default,
    Index(usize),
    /// A listener beyond the capacity.
    Lost,
}

/// A value in the form that its option takes.
#[derive(Clone, Copy)]
enum Value<'a> {
    Flag(bool),
    Number(i64),
    Text(&'a [u8]),
    Words(&'a [u8]),
}

impl Value<'_> {
    const fn is_true(self) -> bool {
        matches!(self, Self::Flag(true))
    }

    const fn is_positive(self) -> bool {
        matches!(self, Self::Number(1..))
    }
}

/// What the check of the ACL file needs to know.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Clients {
    /// Whether clients without a user name get in.
    pub(crate) anonymous: Answer,
    /// The client id is the user name on every listener.
    pub(crate) id_is_name: bool,
}

/// Something that is reported once, with the first place.
#[derive(Debug, Clone, Copy)]
struct Tally {
    first: Option<Location>,
    count: u32,
}

impl Tally {
    const NONE: Self = Self {
        first: None,
        count: 0,
    };

    fn add(&mut self, place: Location) {
        self.first = self.first.or(Some(place));
        self.count = self.count.saturating_add(1);
    }

    fn report<const N: usize>(
        &self,
        severity: Severity,
        kind: FindingKind,
        findings: &mut Findings<N>,
    ) {
        if let Some(first) = self.first {
            findings.push(Finding::new(severity, kind, first).counted(self.count));
        }
    }
}

struct Reader<'f, const L: usize, const N: usize> {
    version: Version,
    findings: &'f mut Findings<N>,

    listeners: [Listener; L],
    len: usize,
    lost: Tally,
    /// Takes the options of a lost listener. Never evaluated.
    scratch: Listener,
    current: Current,
    default: Listener,
    /// The line with `port` or `bind_address`, which open the default listener.
    default_line: Option<Location>,
    /// The first option of the default listener.
    default_option: Option<Location>,
    /// The first option that opens the default listener next to others.
    default_trigger: Option<Location>,

    per_listener: bool,
    security: Security,
    /// An option came that `per_listener_settings` must precede.
    has_security_option: bool,
    has_plugin_line: bool,
    plugins: Tally,
    has_acl_plugin: bool,
    has_include: bool,
    control_api: Option<Location>,
    has_global_connection_limit: bool,
    has_packet_limit: bool,
    has_message_limit: bool,

    bridge: Option<Bridge>,

    seen: Seen,
    seen_listener: Seen,
    seen_bridge: Seen,
}

/// Audits the text of the configuration. `has_acl` tells whether the text of an ACL
/// file was given.
pub(crate) fn audit<const L: usize, const N: usize>(
    text: &[u8],
    has_acl: bool,
    version: Version,
    findings: &mut Findings<N>,
) -> Clients {
    let mut reader = Reader::<L, N> {
        version,
        findings,
        listeners: [Listener::new(Location::CONFIG, false); L],
        len: 0,
        lost: Tally::NONE,
        scratch: Listener::new(Location::CONFIG, false),
        current: Current::None,
        default: Listener::new(Location::CONFIG, false),
        default_line: None,
        default_option: None,
        default_trigger: None,
        per_listener: false,
        security: Security::NONE,
        has_security_option: false,
        has_plugin_line: false,
        plugins: Tally::NONE,
        has_acl_plugin: false,
        has_include: false,
        control_api: None,
        has_global_connection_limit: false,
        has_packet_limit: false,
        has_message_limit: false,
        bridge: None,
        seen: Seen::NONE,
        seen_listener: Seen::NONE,
        seen_bridge: Seen::NONE,
    };
    let content = if let Some(rest) = text.strip_prefix(BYTE_ORDER_MARK) {
        let place = Location::new(Source::Config, 1);
        reader.report(Severity::Medium, FindingKind::ByteOrderMark, place);
        rest
    } else {
        text
    };
    for (number, line) in Lines::new(content) {
        let place = Location::new(Source::Config, number);
        if line.contains(&0) {
            reader.report(Severity::High, FindingKind::NulByte, place);
            break;
        }
        reader.line(line, place);
    }
    reader.finish(has_acl)
}

impl<const L: usize, const N: usize> Reader<'_, L, N> {
    fn report(&mut self, severity: Severity, kind: FindingKind, place: Location) {
        self.findings.report(severity, kind, place);
    }

    fn report_option(
        &mut self,
        severity: Severity,
        kind: FindingKind,
        name: &'static str,
        place: Location,
    ) {
        self.findings
            .push(Finding::new(severity, kind, place).about(name));
    }

    /// `true` for the versions that treat the default listener like others.
    fn is_old(&self) -> bool {
        matches!(self.version, Version::V1_6 | Version::V2_0)
    }

    fn line(&mut self, mut line: &[u8], place: Location) {
        if matches!(line.first(), None | Some(b'#' | b'\r')) {
            return;
        }
        while let Some(rest) = line.strip_suffix(b"\r") {
            line = rest;
        }
        let Some((name, rest)) = word(line) else {
            return;
        };
        if name.starts_with(b"#") {
            return self.report(Severity::Medium, FindingKind::CommentIndented, place);
        }
        if name.starts_with(b"auth_opt_") {
            return self.plugin_option(name, rest, place);
        }
        if name.starts_with(b"plugin_opt_") {
            if self.version == Version::V1_6 {
                return self.report(Severity::Medium, FindingKind::OptionVersion, place);
            }
            return self.plugin_option(name, rest, place);
        }
        let Some((index, entry)) = find(name) else {
            let kind = if name.contains(&b'\t') {
                FindingKind::TabInWord
            } else {
                FindingKind::OptionUnknown
            };
            return self.report(Severity::Medium, kind, place);
        };
        self.option(index, entry, rest, place);
    }

    fn plugin_option(&mut self, name: &[u8], rest: &[u8], place: Location) {
        const NAME: &str = "plugin_opt_*";
        if !self.has_plugin_line {
            self.report_option(Severity::Medium, FindingKind::OptionMisplaced, NAME, place);
        } else if trim(rest).is_empty() {
            self.report_option(Severity::Medium, FindingKind::ValueMissing, NAME, place);
        } else if name.ends_with(b"_opt_acl_file") {
            self.has_acl_plugin = true;
        }
    }

    /// Checks the place, repetition and form of an option, then applies it.
    fn option(&mut self, index: usize, entry: &'static Entry, rest: &[u8], place: Location) {
        let name = entry.name;
        if !entry.is_known_to(self.version) {
            let is_unknown_version = self.version == Version::Unknown;
            let severity = if is_unknown_version {
                Severity::Info
            } else {
                Severity::Medium
            };
            self.report_option(severity, FindingKind::OptionVersion, name, place);
            if !is_unknown_version {
                return;
            }
        }
        if entry.is_deprecated && !self.is_old() {
            self.report_option(Severity::Info, FindingKind::OptionDeprecated, name, place);
        }
        if entry.form == Form::Unused || (name == "dhparamfile" && self.version == Version::V2_1) {
            return;
        }
        if self.is_misplaced(entry) {
            self.report_option(Severity::Medium, FindingKind::OptionMisplaced, name, place);
            // With an unknown version, another version may still accept it.
            if self.version != Version::Unknown || entry.scope == Scope::Bridge {
                return;
            }
        }
        self.check_repetition(index, entry, place);
        let value = match self.read_value(entry, rest) {
            Ok(value) => value,
            Err(kind) => return self.report_option(Severity::Medium, kind, name, place),
        };
        self.note_default_listener(entry, value, place);
        if entry.scope == Scope::Security {
            self.has_security_option = true;
        }
        let is_accepted = match entry.scope {
            Scope::Listener | Scope::AfterListener => self.listener_option(name, value, place),
            Scope::Security => {
                self.security_option(name, value, place);
                true
            }
            Scope::Bridge => self.bridge_option(name, value, place),
            Scope::Global => self.global_option(name, value, place),
            Scope::Plugin => true,
        };
        if !is_accepted {
            self.report_option(Severity::Medium, FindingKind::ValueMalformed, name, place);
        }
    }

    fn is_misplaced(&self, entry: &Entry) -> bool {
        let has_no_listener = self.current == Current::None;
        match entry.scope {
            Scope::Global | Scope::Listener => false,
            Scope::Security => self.per_listener && has_no_listener && !self.is_old(),
            Scope::AfterListener => {
                let needs_own = matches!(entry.name, "plugin_use" | "accept_protocol_versions");
                // Before 2.1 this one needs a `listener` line; `port` is not enough.
                let has_no_line = self.len == 0 && self.lost.count == 0;
                (entry.name == "mount_point" && self.version != Version::V2_1 && has_no_line)
                    || ((has_no_listener || (needs_own && self.current == Current::Default))
                        && !self.is_old())
            }
            Scope::Bridge => self.bridge.is_none(),
            Scope::Plugin => !self.has_plugin_line,
        }
    }

    fn check_repetition(&mut self, index: usize, entry: &Entry, place: Location) {
        let seen = match entry.scope {
            Scope::Listener | Scope::AfterListener => &mut self.seen_listener,
            Scope::Security if self.per_listener => &mut self.seen_listener,
            Scope::Bridge => &mut self.seen_bridge,
            _ => &mut self.seen,
        };
        if !seen.mark(index) {
            return;
        }
        let severity = match entry.repeat {
            Repeat::Each => return,
            Repeat::Last => Severity::Low,
            Repeat::LastSince21 if self.version == Version::V2_1 => Severity::Low,
            Repeat::LastSince21 | Repeat::Refused => Severity::Medium,
        };
        self.report_option(severity, FindingKind::OptionRepeated, entry.name, place);
    }

    fn read_value<'a>(&self, entry: &Entry, rest: &'a [u8]) -> Result<Value<'a>, FindingKind> {
        if entry.form == Form::Text {
            let text = trim(rest);
            return if text.is_empty() {
                Err(FindingKind::ValueMissing)
            } else if is_valid_text(text) {
                Ok(Value::Text(text))
            } else {
                Err(FindingKind::ValueMalformed)
            };
        }
        let Some((first, _)) = word(rest) else {
            return Err(FindingKind::ValueMissing);
        };
        match entry.form {
            Form::Flag => match first {
                b"true" | b"1" => Ok(Value::Flag(true)),
                b"false" | b"0" => Ok(Value::Flag(false)),
                _ => Err(FindingKind::ValueMalformed),
            },
            Form::Number => match plain_number(first) {
                // Only this option has 64 bits in the broker.
                Some(number) if entry.name == "memory_limit" || i32::try_from(number).is_ok() => {
                    Ok(Value::Number(number))
                }
                _ => Err(FindingKind::ValueMalformed),
            },
            Form::Words | Form::Text | Form::Unused => Ok(Value::Words(rest)),
        }
    }

    /// Notes an option that goes to the default listener, and whether the broker
    /// opens that listener because of it.
    fn note_default_listener(&mut self, entry: &Entry, value: Value<'_>, place: Location) {
        let is_listener_option = matches!(entry.scope, Scope::Listener | Scope::AfterListener);
        let is_own = is_listener_option || (entry.scope == Scope::Security && self.per_listener);
        if !is_own || !matches!(self.current, Current::None | Current::Default) {
            return;
        }
        self.current = Current::Default;
        self.default_option = self.default_option.or(Some(place));
        // Since 2.1 every such option opens it. Before, only a value other than the
        // default of certain options.
        let opens = !self.is_old()
            || match entry.name {
                "tls_version" | "http_dir" | "max_topic_alias" | "acl_file" | "auto_id_prefix" => {
                    false
                }
                "allow_anonymous" => self.version == Version::V1_6,
                "allow_zero_length_clientid" => !value.is_true(),
                "protocol" => !matches!(value, Value::Words(rest) if first_word(rest) == b"mqtt"),
                "max_connections" => !matches!(value, Value::Number(..=-1)),
                "max_qos" | "maximum_qos" => !matches!(value, Value::Number(2)),
                _ => !matches!(value, Value::Flag(false)),
            };
        if opens {
            self.default_trigger = self.default_trigger.or(Some(place));
        }
    }

    fn listener_mut(&mut self) -> &mut Listener {
        match self.current {
            Current::Index(index) => self.listeners.get_mut(index).unwrap_or(&mut self.scratch),
            Current::Lost => &mut self.scratch,
            Current::None | Current::Default => &mut self.default,
        }
    }

    /// Applies an option of the current listener. Returns `false` if the broker
    /// refuses the value.
    fn listener_option(&mut self, name: &str, value: Value<'_>, place: Location) -> bool {
        let version = self.version;
        let line = value.is_true().then_some(place);
        if name == "plugin_use" {
            self.has_plugin_line = true;
        }
        let listener = self.listener_mut();
        match (name, value) {
            ("certfile", _) => listener.has_certfile = true,
            ("keyfile", _) => listener.has_keyfile = true,
            ("cafile" | "capath", _) => listener.has_ca = true,
            ("psk_hint", _) => listener.has_psk_hint = true,
            ("require_certificate", _) => listener.requires_certificate = line,
            ("use_identity_as_username", _) => listener.uses_identity = line,
            ("use_subject_as_username", _) => listener.uses_subject = line,
            ("use_username_as_clientid", _) => listener.uses_name_as_id = value.is_true(),
            ("websockets_origin", _) => listener.has_origin = true,
            ("plugin_use", _) => listener.has_plugin = true,
            ("max_connections", _) => listener.has_connection_limit = value.is_positive(),
            ("listener_allow_anonymous", _) => {
                listener.anonymous = Some((value.is_true(), place));
            }
            ("max_qos" | "maximum_qos", Value::Number(number)) => {
                return (0..=2).contains(&number);
            }
            ("tls_version", Value::Text(text)) => {
                let is_old = match text {
                    b"tlsv1.3" | b"tlsv1.2" => false,
                    b"tlsv1.1" => true,
                    _ => return false,
                };
                listener.tls_version = Some((is_old, place));
            }
            ("protocol", Value::Words(rest)) => {
                listener.protocol = match first_word(rest) {
                    b"mqtt" => Protocol::Mqtt,
                    b"websockets" => Protocol::Websockets,
                    b"http_api" if matches!(version, Version::V2_1 | Version::Unknown) => {
                        Protocol::HttpApi
                    }
                    _ => return false,
                };
            }
            _ => {}
        }
        true
    }

    /// Applies an option of the broker or, with `per_listener_settings`, of the
    /// current listener.
    fn security_option(&mut self, name: &str, value: Value<'_>, place: Location) {
        if matches!(name, "plugin" | "auth_plugin") {
            self.has_plugin_line = true;
            self.plugins.add(place);
        }
        let security = if self.per_listener {
            let listener = self.listener_mut();
            if name == "allow_anonymous" {
                // Sets the same value as `listener_allow_anonymous`. The last counts.
                listener.anonymous = None;
            }
            &mut listener.security
        } else {
            &mut self.security
        };
        match name {
            "acl_file" => security.acl_file = Some(place),
            "allow_anonymous" => security.anonymous = Some((value.is_true(), place)),
            "password_file" => security.has_password_file = true,
            "psk_file" => security.psk_file = Some(place),
            "plugin" | "auth_plugin" => security.has_plugin = true,
            _ => {}
        }
    }

    fn bridge_option(&mut self, name: &'static str, value: Value<'_>, place: Location) -> bool {
        let version = self.version;
        let Some(bridge) = self.bridge.as_mut() else {
            return true;
        };
        match (name, value) {
            ("address", Value::Words(rest)) => {
                let Some(is_local) = bridge::addresses(rest) else {
                    return false;
                };
                bridge.is_local = Some(is_local);
            }
            ("topic", Value::Words(rest)) => {
                let Some(topic) = bridge::topic(rest, version) else {
                    return false;
                };
                bridge.has_topic = true;
                if topic.is_everything {
                    let severity = if topic.is_incoming {
                        Severity::Medium
                    } else {
                        Severity::Low
                    };
                    self.report(severity, FindingKind::BridgeAllTopics, place);
                }
                if topic.is_control && topic.is_incoming {
                    self.report(Severity::Medium, FindingKind::BridgeControl, place);
                }
            }
            ("bridge_cafile" | "bridge_capath", _) => bridge.has_ca = true,
            ("bridge_certfile" | "bridge_keyfile", _) => bridge.has_certificate = true,
            ("bridge_tls_use_os_certs", _) => bridge.uses_os_certificates = value.is_true(),
            ("bridge_insecure", _) => bridge.insecure = value.is_true().then_some(place),
            ("bridge_identity", _) => bridge.has_psk_identity = true,
            ("bridge_psk" | "remote_password" | "local_password", _) => {
                if name == "bridge_psk" {
                    bridge.has_psk = true;
                }
                self.report_option(Severity::Low, FindingKind::BridgeSecret, name, place);
            }
            _ => {}
        }
        true
    }

    fn global_option(&mut self, name: &'static str, value: Value<'_>, place: Location) -> bool {
        match (name, value) {
            ("listener", Value::Words(rest)) => return self.start_listener(rest, place),
            // As with `listener`, a bad port still counts.
            ("port", Value::Words(rest)) => {
                self.use_default_listener(place);
                return matches!(plain_number(first_word(rest)), Some(1..=65_535));
            }
            ("bind_address", Value::Text(host)) => {
                self.use_default_listener(place);
                self.default.is_local = is_this_machine(host);
            }
            ("connection", _) => {
                if let Some(bridge) = self.bridge.replace(Bridge::new(place)) {
                    bridge.finish(self.findings);
                }
                self.seen_bridge = Seen::NONE;
            }
            ("per_listener_settings", _) => {
                let is_refused = !self.per_listener || self.version != Version::V2_1;
                if self.has_security_option && value.is_true() && is_refused {
                    let kind = FindingKind::OptionMisplaced;
                    self.report_option(Severity::Medium, kind, name, place);
                } else {
                    // Since 2.1 it cannot be switched off again. Before, the options of
                    // the listeners lose their effect.
                    if self.per_listener && !value.is_true() && self.version == Version::Unknown {
                        self.report(Severity::High, FindingKind::LoginUnclear, place);
                    }
                    self.per_listener = value.is_true() || (self.per_listener && !self.is_old());
                }
            }
            ("global_plugin", _) => {
                self.has_plugin_line = true;
                self.has_security_option = true;
                self.plugins.add(place);
                // Applies to every listener, also with `per_listener_settings`.
                self.security.has_plugin = true;
            }
            ("plugin_load", _) => {
                self.has_plugin_line = true;
                self.plugins.add(place);
            }
            ("include_dir", _) => {
                self.has_include = true;
                self.report(Severity::High, FindingKind::IncludeNotSeen, place);
            }
            ("enable_control_api", _) => self.control_api = value.is_true().then_some(place),
            ("global_max_clients" | "global_max_connections", _) => {
                self.has_global_connection_limit |= value.is_positive();
            }
            ("max_packet_size", Value::Number(size)) => {
                self.has_packet_limit = size >= 20;
                return self.has_packet_limit;
            }
            ("message_size_limit", Value::Number(size)) => {
                self.has_message_limit = (1..=MAX_MESSAGE).contains(&size);
                return self.has_message_limit || size == 0;
            }
            _ => {}
        }
        true
    }

    fn use_default_listener(&mut self, place: Location) {
        self.default_line = self.default_line.or(Some(place));
        // Before 2.1 the options that follow still go to the last `listener`.
        if self.current == Current::None || !self.is_old() {
            self.current = Current::Default;
        }
    }

    /// Reads `listener PORT [ADDRESS]`. A bad port still starts a listener, since
    /// up to 2.0 the broker reads for example `1883/tcp` as 1883.
    fn start_listener(&mut self, rest: &[u8], place: Location) -> bool {
        self.seen_listener = Seen::NONE;
        let (port, rest) = word(rest).unwrap_or_default();
        let address = first_word(rest);
        let address: &[u8] = if address.starts_with(b"#") {
            &[]
        } else {
            address
        };
        let port = plain_number(port);
        let is_socket = port == Some(0) && !address.is_empty() && self.version != Version::V1_6;

        let listener = Listener::new(place, is_socket || is_this_machine(address));
        if let Some(slot) = self.listeners.get_mut(self.len) {
            *slot = listener;
            self.current = Current::Index(self.len);
            self.len += 1;
        } else {
            self.scratch = listener;
            self.current = Current::Lost;
            self.lost.add(place);
        }
        is_socket || matches!(port, Some(1..=65_535))
    }

    /// The options that apply to a listener.
    fn security_of(&self, listener: &Listener) -> Security {
        let mut security = if self.per_listener {
            listener.security
        } else {
            self.security
        };
        security.anonymous = listener.anonymous.or(security.anonymous);
        security.has_plugin |= listener.has_plugin || self.security.has_plugin;
        security
    }

    /// Reports what can only be said at the end of the text.
    fn finish(mut self, has_acl: bool) -> Clients {
        if let Some(bridge) = self.bridge.take() {
            bridge.finish(self.findings);
        }
        self.lost
            .report(Severity::High, FindingKind::TooManyListeners, self.findings);

        let has_listener = self.len > 0 || self.lost.count > 0;
        // The broker works without any line that asks for a listener.
        let is_bare = !has_listener && self.default_line.is_none();
        let is_two = matches!(self.version, Version::V2_0 | Version::V2_1);
        let first = if is_bare {
            if is_two {
                self.report(Severity::Info, FindingKind::LocalOnly, Location::CONFIG);
                // The options of the default listener are lost.
                Some(Listener::new(Location::CONFIG, true))
            } else {
                self.report(Severity::Medium, FindingKind::ListenerMissing, Location::CONFIG);
                Some(self.default)
            }
        } else if let Some(line) = self.default_line {
            self.default.place = line;
            Some(self.default)
        } else if let Some(line) = self.default_trigger {
            self.report(Severity::Medium, FindingKind::ListenerImplicit, line);
            self.default.place = line;
            Some(self.default)
        } else {
            None
        };
        if let Some(line) = self.default_option {
            if first.is_none() || (is_bare && self.version != Version::V1_6) {
                self.report(Severity::Medium, FindingKind::OptionWithoutListener, line);
            }
        }

        let mut totals = Totals::NONE;
        if let Some(listener) = first {
            let origin = if is_bare && (is_two || !self.per_listener) {
                Origin::Bare
            } else if self.per_listener {
                Origin::Default
            } else {
                Origin::Line
            };
            self.finish_listener(&listener, origin, &mut totals);
        }
        for index in 0..self.len {
            if let Some(listener) = self.listeners.get(index).copied() {
                self.finish_listener(&listener, Origin::Line, &mut totals);
            }
        }
        self.finish_totals(&totals, has_acl);

        let is_complete = self.lost.count == 0 && !self.has_include;
        Clients {
            anonymous: if is_complete || totals.anonymous == Answer::Yes {
                totals.anonymous
            } else {
                Answer::Unknown
            },
            id_is_name: is_complete && !totals.has_free_id,
        }
    }

    fn finish_listener(&mut self, listener: &Listener, origin: Origin, totals: &mut Totals) {
        let security = self.security_of(listener);
        let answer = listener.finish(&security, self.version, origin, self.findings);
        totals.anonymous = match (totals.anonymous, answer) {
            (Answer::Yes, _) | (_, Answer::Yes) => Answer::Yes,
            (Answer::Unknown, _) | (_, Answer::Unknown) => Answer::Unknown,
            (Answer::No, Answer::No) => Answer::No,
        };
        totals.has_psk_hint |= listener.has_psk_hint;
        if self.per_listener {
            if let (Some(line), false) = (security.psk_file, listener.has_psk_hint) {
                self.report(Severity::Medium, FindingKind::PskIncomplete, line);
            }
        }
        if !listener.is_local && !listener.has_connection_limit && !self.has_global_connection_limit
        {
            totals.unlimited.add(listener.place);
        }
        if let Some(line) = security.acl_file {
            totals.acl_files.add(line);
        }
        // The HTTP interface has neither names nor topics.
        if listener.protocol == Protocol::HttpApi {
            return;
        }
        totals.has_free_id |= !listener.uses_name_as_id;
        totals.lacks_password_file |= !security.has_password_file;
        if security.acl_file.is_none() {
            totals.lacks_acl = true;
            if !security.has_plugin {
                totals.without_acl.add(listener.place);
                totals.is_open_remotely |= !listener.is_local;
            }
        }
    }

    fn finish_totals(&mut self, totals: &Totals, has_acl: bool) {
        if let (Some(line), false) = (self.security.psk_file, totals.has_psk_hint) {
            if self.lost.count == 0 {
                self.report(Severity::Medium, FindingKind::PskIncomplete, line);
            }
        }

        let severity = if totals.lacks_password_file || totals.lacks_acl {
            Severity::Medium
        } else {
            Severity::Low
        };
        self.plugins
            .report(severity, FindingKind::PluginDecides, self.findings);

        let severity = if totals.is_open_remotely {
            Severity::Medium
        } else {
            Severity::Low
        };
        totals
            .without_acl
            .report(severity, FindingKind::AclNone, self.findings);
        if let Some(line) = self.control_api {
            let severity = if totals.without_acl.count > 0 {
                Severity::Medium
            } else {
                Severity::Info
            };
            self.report(severity, FindingKind::ControlApi, line);
        }

        // Without `per_listener_settings` all listeners share one file.
        // A listener beyond the capacity may have one too.
        let is_unused = !self.has_acl_plugin && !self.has_include && self.lost.count == 0;
        let has_several = self.per_listener && totals.acl_files.count > 1;
        match totals.acl_files.first {
            Some(line) if !has_acl || has_several => {
                self.report(Severity::Medium, FindingKind::AclNotSupplied, line);
            }
            None if has_acl && is_unused => {
                self.report(Severity::Medium, FindingKind::AclUnused, Location::ACL);
            }
            _ => {}
        }

        totals
            .unlimited
            .report(Severity::Info, FindingKind::NoConnectionLimit, self.findings);
        // Version 2.1 has a limit of 2,000,000 bytes by default.
        if self.version != Version::V2_1 && !self.has_packet_limit && !self.has_message_limit {
            let kind = FindingKind::NoMessageLimit;
            self.report(Severity::Info, kind, Location::CONFIG);
        }
    }
}

/// What the listeners have in common.
#[derive(Debug, Clone, Copy)]
struct Totals {
    anonymous: Answer,
    has_psk_hint: bool,
    /// Clients of some listener choose their client id.
    has_free_id: bool,
    lacks_password_file: bool,
    lacks_acl: bool,
    acl_files: Tally,
    /// Listeners with neither ACL nor plugin.
    without_acl: Tally,
    is_open_remotely: bool,
    unlimited: Tally,
}

impl Totals {
    const NONE: Self = Self {
        anonymous: Answer::No,
        has_psk_hint: false,
        has_free_id: false,
        lacks_password_file: false,
        lacks_acl: false,
        acl_files: Tally::NONE,
        without_acl: Tally::NONE,
        is_open_remotely: false,
        unlimited: Tally::NONE,
    };
}

fn first_word(text: &[u8]) -> &[u8] {
    word(text).unwrap_or_default().0
}
