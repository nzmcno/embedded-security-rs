//! Judges the rules of a text one after the other.

use crate::command::{
    judge, judge_builtin, judge_place, judge_text, judge_unit, open_to_all, report_invalid,
};
use crate::device::{DeviceKind, Scope};
use crate::finding::{FindingKind, Place, Report, Severity, TextSource};
use crate::input::MAX_FILE_LEN;
use crate::jumps::{Jumps, Labels, Outcome};
use crate::lines::{is_blank, is_misleading, next_rule, trim_start, Buffer, End, Pieces};
use crate::pattern::alternatives;
use crate::rule::{self, parse_mode, Key, Operator, Rule, Token};
use crate::secret;
use crate::value::{has_signs, Meaning, Substitutions};

/// Number of kinds of device.
const KINDS: usize = DeviceKind::Unknown as usize + 1;

/// The last rule that closed each kind of device.
pub(crate) struct Closed([Option<Place>; KINDS]);

impl Closed {
    pub(crate) const fn new() -> Self {
        Self([None; KINDS])
    }

    fn set(&mut self, kind: DeviceKind, place: Place) {
        if let Some(entry) = self.0.get_mut(kind as usize) {
            *entry = Some(place);
        }
    }

    fn get(&self, kind: DeviceKind) -> Option<Place> {
        self.0.get(kind as usize).copied().flatten()
    }
}

/// Judges one text.
pub(crate) fn judge_file(text: &[u8], closed: &mut Closed, report: &mut Report<'_>) {
    if text.len() > MAX_FILE_LEN {
        report.add(Severity::High, FindingKind::FileTooLarge);
        return;
    }
    if is_utf16(text) {
        report.add(Severity::High, FindingKind::Utf16);
        return;
    }
    let is_empty = Pieces::new(text)
        .all(|piece| matches!(trim_start(piece.bytes).first(), None | Some(b'#')));
    if is_empty {
        report.add(Severity::Info, FindingKind::NoRules);
    }
    judge_form(text, report);
    let labels = Labels::read(text);
    let mut jumps = Jumps::new();
    if let Some(line) = labels.overflow {
        report.go_to(line);
        report.add(Severity::Medium, FindingKind::TooManyLabels);
        jumps.switch_off();
    }

    let mut pieces = Pieces::new(text);
    let mut buffer = Buffer::new();
    let mut number = 0u32;
    while let Some(found) = next_rule(&mut pieces, &mut buffer) {
        number = number.saturating_add(1);
        report.go_to(found.line);
        jumps.arrive(number);
        if found.comment_inside {
            report.add(Severity::Low, FindingKind::CommentInRule);
        }
        if found.too_long {
            report.add(Severity::High, FindingKind::RuleTooLong);
            continue;
        }
        let text = buffer.text();
        let mut rule = rule::read(text, |severity, kind| report.add(severity, kind));
        let text: &[u8] = text;
        if found.unfinished {
            rule.is_ignored = true;
            report.add(Severity::Medium, FindingKind::ContinuedAtEnd);
        }
        if rule.tokens().any(is_effect) {
            if let Some(line) = jumps.skipping_line() {
                let place = Place {
                    line: Some(line),
                    ..report.place()
                };
                report.add_related(Severity::Low, FindingKind::RuleSkipped, Some(place));
            }
        }
        judge_rule(&rule, text, jumps.scope(), closed, report);
        match jumps.follow(&rule, text, &labels, number, found.line) {
            Outcome::Fine => {}
            Outcome::LabelMissing => report.add(Severity::Medium, FindingKind::LabelMissing),
            Outcome::TooMany => report.add(Severity::Medium, FindingKind::TooManyLabels),
        }
    }
}

/// Whether the text begins like UTF-16, with a byte order mark or without.
fn is_utf16(text: &[u8]) -> bool {
    match text {
        [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..] => true,
        [first, second, third, fourth, ..] => {
            let is_nul = [first, second, third, fourth].map(|byte| *byte == 0);
            is_nul == [true, false, true, false] || is_nul == [false, true, false, true]
        }
        _ => false,
    }
}

fn judge_form(text: &[u8], report: &mut Report<'_>) {
    let (mut has_nul, mut has_return) = (false, false);
    for piece in Pieces::new(text) {
        report.go_to(piece.line);
        if is_misleading(piece.bytes) {
            report.add(Severity::Medium, FindingKind::MisleadingCharacter);
        }
        if piece.end == End::Nul && !has_nul {
            has_nul = true;
            report.add(Severity::High, FindingKind::NulByte);
        }
        if matches!(piece.end, End::Both | End::CarriageReturn) && !has_return {
            has_return = true;
            report.add(Severity::Medium, FindingKind::CarriageReturn);
        }
    }
}

/// Whether the expression does something, apart from jumps.
fn is_effect(token: Token) -> bool {
    !token.is_condition() && !matches!(token.key, Key::Goto | Key::Label)
}

fn judge_rule(
    rule: &Rule,
    text: &[u8],
    reached: Scope,
    closed: &mut Closed,
    report: &mut Report<'_>,
) {
    let scope = rule
        .tokens()
        .filter(|token| token.is_condition())
        .fold(reached, |scope, token| scope.and(Scope::of(token, text)));
    if rule.tokens().any(|token| never_matches(token, text)) {
        report.add(Severity::Medium, FindingKind::NeverMatches);
    }
    if scope.is_removal {
        // Nodes of `static_node` get their permissions at the start, whatever the
        // conditions say.
        let has_nodes = static_nodes(rule, text).next().is_some();
        let has_no_effect = |token: Token| match token.key {
            Key::Owner | Key::Group | Key::Mode => !has_nodes,
            Key::Name | Key::Symlink => !token.is_condition(),
            _ => false,
        };
        if rule.tokens().any(has_no_effect) {
            report.add(Severity::Low, FindingKind::NoEffectOnRemove);
        }
        if has_nodes {
            judge_access(rule, text, None, closed, report);
        }
    } else {
        judge_access(rule, text, Some(scope), closed, report);
        judge_links(rule, text, report);
    }
    for token in rule.tokens() {
        judge_token(token, text, scope, report);
    }
}

/// Whether a condition can never be true.
fn never_matches(token: Token, text: &[u8]) -> bool {
    const ACTIONS: [&[u8]; 8] = [
        b"add", b"remove", b"change", b"move", b"online", b"offline", b"bind", b"unbind",
    ];
    if token.operator == Operator::Unequal {
        return false;
    }
    let value = token.value(text);
    match token.key {
        Key::Action => alternatives(value).all(|action| {
            !action.iter().any(|byte| b"*?[\\".contains(byte))
                && !ACTIONS.iter().any(|known| {
                    if token.any_case {
                        known.eq_ignore_ascii_case(action)
                    } else {
                        *known == action
                    }
                })
        }),
        // They begin with `/devices/`.
        Key::Devpath => {
            alternatives(value).all(|path| path.is_empty() || path.starts_with(b"/sys/"))
        }
        Key::Kernel
        | Key::Kernels
        | Key::Subsystem
        | Key::Subsystems
        | Key::Driver
        | Key::Drivers => {
            // Every device has a name and a subsystem, and the name has no directory.
            let is_wrong = |name: &[u8]| match token.key {
                Key::Kernel | Key::Kernels => name.is_empty() || name.starts_with(b"/"),
                Key::Subsystem => name.is_empty(),
                _ => false,
            };
            // Values of conditions are not substituted.
            alternatives(value).all(is_wrong)
                || Substitutions::new(value).any(|part| part.meaning != Meaning::Invalid)
        }
        _ => false,
    }
}

/// The parts of an `OPTIONS` value.
fn options(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|byte| *byte == b',').map(<[u8]>::trim_ascii)
}

/// The devices that `static_node` names.
fn static_nodes<'t>(
    rule: &'t Rule,
    text: &'t [u8],
) -> impl Iterator<Item = Scope> + 't {
    rule.values(Key::Options, text)
        .flat_map(options)
        .filter_map(|option| option.strip_prefix(b"static_node="))
        .map(Scope::of_name)
}

/// The devices of the rule, and those that `static_node` names. The report leaves out
/// what it has already.
fn scopes<'t>(
    rule: &'t Rule,
    text: &'t [u8],
    scope: Option<Scope>,
) -> impl Iterator<Item = Scope> + 't {
    scope.into_iter().chain(static_nodes(rule, text))
}

/// Judges who gets access. `scope` is `None` if only static nodes count.
fn judge_access(
    rule: &Rule,
    text: &[u8],
    scope: Option<Scope>,
    closed: &mut Closed,
    report: &mut Report<'_>,
) {
    let mut owner = 0u16;
    let mut group = 0u16;
    let mut has_mode = false;
    for token in rule.tokens().filter(|token| token.key == Key::Mode) {
        has_mode = true;
        let value = token.value(text);
        let Some(mode) = parse_mode(value) else {
            let kind = if has_signs(value) {
                FindingKind::ValueUnclear
            } else {
                FindingKind::ValueWrong
            };
            report.add(Severity::Medium, kind);
            owner = 6;
            group = 6;
            continue;
        };
        if mode & 0o7111 != 0 {
            report.add(Severity::Low, FindingKind::ModeOdd);
        }
        owner |= (mode >> 6) & 6;
        group |= (mode >> 3) & 6;
        let access = mode & 6;
        for scope in scopes(rule, text, scope) {
            let kind = scope.kind();
            if access == 0 {
                if !rule.is_ignored {
                    closed.set(kind, report.place());
                }
                continue;
            }
            let Some(severity) = kind.severity(access, scope.is_specific()) else {
                continue;
            };
            let earlier = closed.get(kind).filter(|place| *place != report.place());
            report.add_related(severity, open_to_all(access, scope), earlier);
            if token.operator == Operator::Final && severity >= Severity::Medium {
                report.add(Severity::Low, FindingKind::OpenFinal);
            }
        }
    }
    // 0660 is the default with a group.
    if !has_mode {
        owner = 6;
        group = 6;
    }
    for token in rule.tokens() {
        match token.key {
            Key::Owner => judge_account(token, text, owner, scopes(rule, text, scope), report),
            Key::Group => judge_account(token, text, group, scopes(rule, text, scope), report),
            Key::Tag if !token.is_condition() && token.operator != Operator::Remove => {
                let tag = token.value(text);
                if tag == b"uaccess" || tag.starts_with(b"xaccess") {
                    // Static nodes get the tag too.
                    for scope in scopes(rule, text, scope) {
                        let kind = scope.kind();
                        let severity = if kind.is_sensitive(scope.is_specific()) {
                            Severity::Low
                        } else {
                            Severity::Info
                        };
                        report.add(severity, FindingKind::UserAccess(kind));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Judges an owner or group that gets `access`.
fn judge_account(
    token: Token,
    text: &[u8],
    access: u16,
    scopes: impl Iterator<Item = Scope>,
    report: &mut Report<'_>,
) {
    /// Groups to which people are usually added. 100 is `users` on many systems.
    const BROAD: [&[u8]; 8] = [
        b"100",
        b"all",
        b"everyone",
        b"guest",
        b"guests",
        b"plugdev",
        b"staff",
        b"users",
    ];
    /// Accounts for programs without an account of their own.
    const SHARED: [&[u8]; 3] = [b"65534", b"nobody", b"nogroup"];

    let name = token.value(text);
    if has_signs(name) {
        report.add(Severity::Medium, FindingKind::ValueUnclear);
        return;
    }
    if name.is_empty() || name.iter().copied().any(is_blank) {
        report.add(Severity::Medium, FindingKind::ValueWrong);
        return;
    }
    if access == 0 || name == b"root" || name == b"0" {
        return;
    }
    let is_group = token.key == Key::Group;
    for scope in scopes {
        let kind = scope.kind();
        let severity = kind
            .severity(access, scope.is_specific())
            .map_or(Severity::Info, lower);
        if SHARED.contains(&name) {
            report.add(severity.max(Severity::Low), FindingKind::SharedAccount(kind));
        } else if is_group && BROAD.contains(&name) {
            if severity > Severity::Info {
                report.add(severity, FindingKind::BroadGroup(kind));
            }
        } else if let Some(severity) = kind.severity_of_account(name, is_group) {
            report.add(severity, FindingKind::UnusualAccount(kind));
        }
    }
    let number = core::str::from_utf8(name)
        .ok()
        .and_then(|name| name.parse::<u32>().ok());
    if number.is_some_and(|number| (1000..=65533).contains(&number)) {
        report.add(Severity::Low, FindingKind::NonSystemAccount);
    }
}

/// One step less serious.
const fn lower(severity: Severity) -> Severity {
    match severity {
        Severity::High => Severity::Medium,
        Severity::Medium => Severity::Low,
        Severity::Low | Severity::Info => Severity::Info,
    }
}

/// Judges the names that a rule gives.
fn judge_links(rule: &Rule, text: &[u8], report: &mut Report<'_>) {
    let is_raw = rule
        .values(Key::Options, text)
        .flat_map(options)
        .any(|option| option == b"string_escape=none");
    let names = rule.tokens().filter(|token| {
        matches!(token.key, Key::Name | Key::Symlink)
            && !token.is_condition()
            && token.operator != Operator::Remove
    });
    for token in names {
        let value = token.value(text);
        report_invalid(value, report);
        let mut parts = value.split(|byte| *byte == b'/' || is_blank(*byte));
        if parts.any(|part| part == b"..") {
            report.add(Severity::Medium, FindingKind::ValueWrong);
        }
        for part in Substitutions::new(value) {
            let Meaning::Text(source) = part.meaning else {
                continue;
            };
            let severity = match (source, is_raw) {
                (TextSource::Cleaned, false) => Severity::Info,
                (TextSource::Cleaned, true) | (_, false) => Severity::Low,
                (_, true) => Severity::Medium,
            };
            report.add(severity, FindingKind::TextInLink(source));
        }
    }
}

/// Judges what an expression does, apart from access and names.
fn judge_token(token: Token, text: &[u8], scope: Scope, report: &mut Report<'_>) {
    let attribute = token.attribute(text);
    let value = token.value(text);
    match token.key {
        Key::Program => judge(value, scope, report),
        Key::Import => match attribute {
            b"program" => judge(value, scope, report),
            b"builtin" => judge_builtin(value, report),
            b"file" => {
                report_invalid(value, report);
                judge_place(value, report);
                judge_texts(value, true, report);
            }
            _ => {}
        },
        Key::Run => {
            if matches!(token.operator, Operator::Assign | Operator::Final) {
                report.add(Severity::Low, FindingKind::RunListReplaced);
            }
            if attribute == b"builtin" {
                judge_builtin(value, report);
            } else {
                judge(value, scope, report);
            }
        }
        Key::Env if !token.is_condition() => judge_property(attribute, value, report),
        Key::Attr if !token.is_condition() => judge_attribute(attribute, value, scope, report),
        Key::Sysctl if !token.is_condition() => {
            report.add(Severity::Info, FindingKind::KernelParameter);
        }
        Key::SecLabel => report.add(Severity::Info, FindingKind::SecurityLabel),
        Key::Options => options(value).for_each(|option| judge_option(option, report)),
        _ => {}
    }
}

fn judge_texts(value: &[u8], is_path: bool, report: &mut Report<'_>) {
    for part in Substitutions::new(value) {
        if let Meaning::Text(source) = part.meaning {
            judge_text(source, is_path, report);
        }
    }
}

fn judge_property(name: &[u8], value: &[u8], report: &mut Report<'_>) {
    report_invalid(value, report);
    if secret::in_property(name, value) {
        report.add(Severity::Medium, FindingKind::Secret);
    }
    match name {
        b"SYSTEMD_WANTS" | b"SYSTEMD_USER_WANTS" => {
            for unit in value.split(|byte| is_blank(*byte)) {
                if !unit.is_empty() {
                    judge_unit(unit, report);
                }
            }
            judge_texts(value, false, report);
        }
        b"UDISKS_AUTO" if value == b"1" => {
            report.add(Severity::Low, FindingKind::AutomaticMount);
        }
        _ => {}
    }
}

fn judge_attribute(name: &[u8], value: &[u8], scope: Scope, report: &mut Report<'_>) {
    report_invalid(value, report);
    let last = name
        .rsplit(|byte| matches!(byte, b'/' | b']'))
        .next()
        .unwrap_or_default();
    if !matches!(
        last,
        b"authorized" | b"authorized_default" | b"interface_authorized_default"
    ) {
        return;
    }
    match value {
        b"1" => {
            let severity = if scope.is_specific() {
                Severity::Info
            } else {
                Severity::Low
            };
            report.add(severity, FindingKind::UsbAuthorized);
        }
        // Nothing, or only what is built in.
        b"0" | b"2" => {}
        _ => report.add(Severity::Medium, FindingKind::ValueUnclear),
    }
}

fn judge_option(option: &[u8], report: &mut Report<'_>) {
    const KNOWN: [&[u8]; 6] = [
        b"db_persist",
        b"dump",
        b"dump-json",
        b"string_escape=none",
        b"string_escape=replace",
        b"watch",
    ];
    const WITH_VALUE: [&[u8]; 2] = [b"link_priority=", b"static_node="];
    const QUIET_LEVELS: [&[u8]; 8] = [
        b"emerg", b"alert", b"crit", b"err", b"0", b"1", b"2", b"3",
    ];
    if let Some(level) = option.strip_prefix(b"log_level=") {
        if QUIET_LEVELS.contains(&level) {
            report.add(Severity::Low, FindingKind::LogLowered);
        }
    } else if option == b"nowatch" {
        report.add(Severity::Info, FindingKind::WatchOff);
    } else if matches!(option, b"last_rule" | b"ignore_device" | b"ignore_remove") {
        report.add(Severity::Medium, FindingKind::OptionRemoved);
    } else if !KNOWN.contains(&option) && !WITH_VALUE.iter().any(|known| option.starts_with(known))
    {
        report.add(Severity::Low, FindingKind::OptionUnknown);
    }
}
