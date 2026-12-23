//! The audit: reads all files into a table of lines, finds the lines that count, and judges them.

use crate::finding::FindingKind as Kind;
use crate::input::{status, Order, Status};
use crate::judge::{judge, severity_if_unclear, worst_severity, Context, Forwarding, Judgement};
use crate::lines::{encoding, has_misleading_character, lines, Encoding, Line};
use crate::name::{Scope, Target};
use crate::setting::Rule;
use crate::value::parse_number;
use crate::{
    ConfigFile, DeviceRole, Finding, Report, Setting, SettingSet, Severity, Tool, MAX_ASSIGNMENTS,
    MAX_FILES, MAX_TOTAL_LEN,
};

/// Audits the files and stores up to `N` findings.
///
/// An empty report is not possible for real files: settings that they do not contain are counted
/// in a finding. No finding above `Info` means that none of the checks found anything. It does not
/// mean that the device is safe.
#[must_use]
pub fn audit_sysctl<const N: usize>(
    files: &[ConfigFile<'_>],
    tool: Tool,
    role: DeviceRole,
) -> Report<N> {
    let mut report = Report::new();
    let missing = visit_findings(files, tool, role, |finding| report.push(finding));
    report.missing = missing;
    report
}

/// Audits the files and passes every finding to `sink`, without a limit on their number.
///
/// Returns the settings of the table for which no line was evaluated. Their values are unknown.
pub fn visit_findings(
    files: &[ConfigFile<'_>],
    tool: Tool,
    role: DeviceRole,
    sink: impl FnMut(Finding),
) -> SettingSet {
    let mut auditor = Auditor {
        tool,
        context: Context::new(role),
        entries: Entries::new(),
        other_settings: 0,
        sink,
    };
    auditor.run(files)
}

/// File and line.
#[derive(Clone, Copy)]
struct At {
    file: u8,
    line: u32,
}

/// A line that names a setting of the table.
#[derive(Clone, Copy)]
struct Entry<'a> {
    setting: Setting,
    scope: Scope<'a>,
    /// `None` if the line excludes the setting from patterns.
    value: Option<&'a [u8]>,
    at: At,
    /// Whether the value may be the one that the tool sets.
    counts: bool,
}

impl Entry<'_> {
    const EMPTY: Self = Self {
        setting: Setting::IpForward,
        scope: Scope::Global,
        value: None,
        at: At { file: 0, line: 0 },
        counts: false,
    };

    fn has_same_target(&self, other: &Entry<'_>) -> bool {
        self.setting == other.setting && self.scope.is_same(other.scope)
    }
}

/// The lines that name a setting of the table, in the order in which the tool reads them.
struct Entries<'a> {
    items: [Entry<'a>; MAX_ASSIGNMENTS],
    len: usize,
    has_overflowed: bool,
}

impl<'a> Entries<'a> {
    const fn new() -> Self {
        Self {
            items: [Entry::EMPTY; MAX_ASSIGNMENTS],
            len: 0,
            has_overflowed: false,
        }
    }

    fn push(&mut self, entry: Entry<'a>) {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = entry;
                self.len += 1;
            }
            None => self.has_overflowed = true,
        }
    }

    fn all(&self) -> &[Entry<'a>] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    fn get(&self, index: usize) -> Option<Entry<'a>> {
        self.all().get(index).copied()
    }

    fn set_counts(&mut self, index: usize) {
        if let Some(entry) = self.items.get_mut(index) {
            entry.counts = true;
        }
    }
}

/// Whether something is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protection {
    Weak,
    Strong,
    Unknown,
}

/// What the lines say about a setting for `all`, `default` or a pattern. The number is the index
/// of the line.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Missing,
    Strong(usize),
    Unclear,
    Weak(usize, Severity),
}

impl State {
    const fn protection(self) -> Protection {
        match self {
            Self::Missing | Self::Unclear => Protection::Unknown,
            Self::Strong(_) => Protection::Strong,
            Self::Weak(..) => Protection::Weak,
        }
    }

    /// The highest one counts if several lines are possible.
    const fn rank(self) -> u8 {
        match self {
            Self::Missing => 0,
            Self::Strong(_) => 1,
            Self::Unclear => 2,
            Self::Weak(_, severity) => 3 + severity as u8,
        }
    }
}

struct Auditor<'a, F> {
    tool: Tool,
    context: Context,
    entries: Entries<'a>,
    other_settings: u32,
    sink: F,
}

impl<'a, F: FnMut(Finding)> Auditor<'a, F> {
    fn report(&mut self, at: At, severity: Severity, kind: Kind) {
        (self.sink)(Finding {
            severity,
            kind,
            file: Some(at.file),
            line: Some(at.line),
        });
    }

    /// Reports something that concerns no single file.
    fn report_whole(&mut self, severity: Severity, kind: Kind) {
        (self.sink)(Finding {
            severity,
            kind,
            file: None,
            line: None,
        });
    }

    fn report_weak(&mut self, at: At, setting: Setting, severity: Severity) {
        let kind = if severity == Severity::Info {
            Kind::Note(setting)
        } else {
            Kind::Weak(setting)
        };
        self.report(at, severity, kind);
    }

    fn report_file(&mut self, file: u8, severity: Severity, kind: Kind) {
        (self.sink)(Finding {
            severity,
            kind,
            file: Some(file),
            line: None,
        });
    }

    fn run(&mut self, files: &[ConfigFile<'a>]) -> SettingSet {
        let mut missing = SettingSet::all();
        if files.is_empty() {
            self.report_whole(Severity::High, Kind::NoFiles);
            return missing;
        }
        let total_len = files
            .iter()
            .fold(0usize, |sum, file| sum.saturating_add(file.content.len()));
        if files.len() > MAX_FILES || total_len > MAX_TOTAL_LEN {
            self.report_whole(Severity::High, Kind::LimitExceeded);
            return missing;
        }
        if self.tool == Tool::Unknown {
            self.report_whole(Severity::Low, Kind::ToolNotStated);
        }

        for index in Order::new(self.tool, files).iter() {
            let Some(file) = files.get(usize::from(index)) else {
                break;
            };
            match status(self.tool, files, file) {
                Status::Read => self.read_file(index, file.content),
                Status::Replaced => self.report_file(index, Severity::Info, Kind::FileReplaced),
                Status::NotRead => self.report_file(index, Severity::Medium, Kind::FileNotRead),
            }
        }
        if self.entries.has_overflowed {
            self.report_whole(Severity::High, Kind::LimitExceeded);
            return missing;
        }

        self.find_counting_lines();
        self.find_context();
        for index in 0..self.entries.len {
            self.check_entry(index);
        }
        for setting in Setting::ALL {
            if let Some(rule) = setting.rule() {
                self.check_interfaces(setting, rule);
            }
        }
        self.check_reset_by_forwarding();

        if self.other_settings > 0 {
            let kind = Kind::OtherSettings(self.other_settings);
            self.report_whole(Severity::Info, kind);
        }
        for entry in self.entries.all() {
            if entry.value.is_some() {
                missing.remove(entry.setting);
            }
        }
        if !missing.is_empty() {
            self.report_whole(Severity::Info, Kind::SettingsMissing(missing.len()));
        }
        missing
    }

    fn read_file(&mut self, file: u8, content: &'a [u8]) {
        let content = match encoding(content) {
            Encoding::Plain(content) => content,
            Encoding::Marked(content) => {
                self.report(At { file, line: 1 }, Severity::Medium, Kind::ByteOrderMark);
                content
            }
            Encoding::Utf16 => {
                self.report_file(file, Severity::High, Kind::Utf16);
                return;
            }
        };
        let mut has_carriage_return = false;
        let mut has_character = false;
        for (line, text) in lines(content) {
            let at = At { file, line };
            if text.contains(&0) {
                self.report(at, Severity::High, Kind::NulByte);
                continue;
            }
            if !has_carriage_return && text.ends_with(b"\r") {
                has_carriage_return = true;
                self.report(at, Severity::Medium, Kind::CarriageReturn);
            }
            if !has_character && has_misleading_character(text) {
                has_character = true;
                self.report(at, Severity::Medium, Kind::MisleadingCharacter);
            }
            if let Some(line) = Line::parse(text) {
                self.read_line(at, &line);
            }
        }
    }

    /// Checks the form of a line and stores it if it names a setting of the table.
    fn read_line(&mut self, at: At, line: &Line<'a>) {
        if line.value.is_none() && !(line.has_dash && self.tool.is_documented()) {
            self.report(at, Severity::Medium, Kind::NoEqualsSign);
            return;
        }
        let target = line.name.target();
        if line.name.has_leading_slash || matches!(target, Target::Unusual) {
            self.report(at, Severity::Medium, Kind::NameUnusual);
        }
        let (setting, scope) = match target {
            Target::Known(setting, scope) => (setting, scope),
            Target::LikelyWrong(setting) => {
                self.report(at, Severity::Medium, Kind::NameLikelyWrong(setting));
                return;
            }
            Target::Pattern => {
                self.report(at, Severity::Medium, Kind::PatternNotEvaluated);
                return;
            }
            Target::Unusual => return,
            Target::Other => {
                self.other_settings = self.other_settings.saturating_add(1);
                return;
            }
        };
        self.check_name(at, line, setting, scope);
        self.entries.push(Entry {
            setting,
            scope,
            value: line.value,
            at,
            counts: false,
        });
    }

    /// Reports what is special about the name of a setting of the table.
    fn check_name(&mut self, at: At, line: &Line<'a>, setting: Setting, scope: Scope<'a>) {
        let interface = match scope {
            Scope::Named(interface) => Some(interface),
            _ => None,
        };
        let is_partial_pattern = interface.is_some_and(|interface| interface.is_pattern());
        let is_pattern = is_partial_pattern || matches!(scope, Scope::Every);
        let is_systemd = self.tool == Tool::SystemdSysctl;

        if interface.is_some_and(|interface| interface.is_split()) {
            self.report(at, Severity::Medium, Kind::InterfaceNameSplit(setting));
        }
        if line.name.has_slash() && !self.tool.is_documented() {
            self.report(at, Severity::Low, Kind::SeparatorUnclear(setting));
        }
        if is_partial_pattern {
            self.report(at, Severity::Medium, Kind::PatternNotEvaluated);
        }
        if (is_pattern || line.value.is_none()) && !is_systemd {
            self.report(at, Severity::Medium, Kind::PatternVersion(setting));
        }
        if line.value.is_none() {
            self.report(at, Severity::Info, Kind::Excluded(setting));
            return;
        }
        if line.has_dash {
            self.report(at, Severity::Low, Kind::LeadingDash(setting));
        }
        if interface.is_some() && !is_pattern && !is_systemd {
            self.report(at, Severity::Low, Kind::InterfaceMayNotExist(setting));
        }
        if matches!(
            setting,
            Setting::BridgeCallIptables
                | Setting::BridgeCallIp6tables
                | Setting::BridgeCallArptables
        ) {
            self.report(at, Severity::Info, Kind::NeedsModule(setting));
        }
    }

    /// Marks the lines whose values may be the ones that are set, and reports the others.
    fn find_counting_lines(&mut self) {
        for index in 0..self.entries.len {
            let Some(entry) = self.entries.get(index) else {
                return;
            };
            let Some(value) = entry.value else {
                // Whether an exclusion takes back an earlier line for the same name is not
                // documented.
                let is_set_before = self
                    .entries
                    .all()
                    .iter()
                    .take(index)
                    .any(|other| other.value.is_some() && entry.has_same_target(other));
                if is_set_before {
                    let kind = Kind::OrderMatters(entry.setting);
                    self.report(entry.at, Severity::Medium, kind);
                }
                continue;
            };
            if !self.tool.is_documented() {
                self.entries.set_counts(index);
                let has_other_value = self
                    .entries
                    .all()
                    .iter()
                    .skip(index.saturating_add(1))
                    .filter(|other| entry.has_same_target(other))
                    .any(|other| other.value.is_some_and(|other| other != value));
                if has_other_value {
                    let kind = Kind::OrderMatters(entry.setting);
                    self.report(entry.at, Severity::Medium, kind);
                }
                continue;
            }
            let counting = self.counting_line(&entry).unwrap_or(index);
            if counting == index {
                self.entries.set_counts(index);
            } else if self.entries.get(counting).and_then(|other| other.value) != Some(value) {
                let kind = if counting < index {
                    Kind::Latched(entry.setting)
                } else {
                    Kind::Overridden(entry.setting)
                };
                self.report(entry.at, Severity::Low, kind);
            }
        }
    }

    /// Returns the index of the line that counts among those with the same target: the last one,
    /// or for tools that write line by line the first that cannot be taken back.
    fn counting_line(&self, entry: &Entry<'_>) -> Option<usize> {
        let mut last = None;
        for (index, other) in self.entries.all().iter().enumerate() {
            let Some(value) = other.value.filter(|_| entry.has_same_target(other)) else {
                continue;
            };
            last = Some(index);
            let is_latched = other.setting.latch().is_some_and(|latch| {
                parse_number(value).is_ok_and(|number| number.value == latch)
            });
            if is_latched && self.tool.is_procps() {
                break;
            }
        }
        last
    }

    fn find_context(&mut self) {
        self.context.ipv4 = self.forwarding(&[Setting::IpForward, Setting::Ipv4Forwarding]);
        self.context.ipv6 = self.forwarding(&[Setting::Ipv6Forwarding]);
        let setting = Setting::Ipv4AcceptRedirects;
        let for_all = self.state(setting, Scope::All).protection();
        let by_default = self.state(setting, Scope::Default).protection();
        self.context.redirects_off =
            self.combine(Rule::ByForwarding, for_all, by_default) == Protection::Strong;
    }

    /// Whether the lines switch forwarding on or off for the device, without an exception.
    fn forwarding(&self, settings: &[Setting]) -> Forwarding {
        let mut whole_device = [false; 2];
        let mut anywhere = [false; 2];
        for entry in self.entries.all() {
            if !entry.counts || !settings.contains(&entry.setting) {
                continue;
            }
            let is_whole = matches!(entry.scope, Scope::Global | Scope::All);
            // An unclear value can be both.
            let (off, on) = match entry.value.map(parse_number) {
                Some(Ok(number)) => (number.value == 0, number.value != 0),
                Some(Err(_)) => (true, true),
                None => (false, false),
            };
            anywhere = [anywhere[0] || off, anywhere[1] || on];
            whole_device = [
                whole_device[0] || (off && is_whole),
                whole_device[1] || (on && is_whole),
            ];
        }
        match (whole_device, anywhere) {
            ([_, true], [false, _]) => Forwarding::On,
            ([true, _], [_, false]) => Forwarding::Off,
            _ => Forwarding::Unknown,
        }
    }

    /// What the lines for exactly this scope say.
    fn own_state(&self, setting: Setting, scope: Scope<'_>) -> State {
        let mut state = State::Missing;
        for (index, entry) in self.entries.all().iter().enumerate() {
            if !entry.counts || entry.setting != setting || !entry.scope.is_same(scope) {
                continue;
            }
            let Some(value) = entry.value else {
                continue;
            };
            let new = match judge(setting, value, &self.context) {
                Judgement::Fine | Judgement::Note => State::Strong(index),
                Judgement::Weak(severity) => State::Weak(index, severity),
                Judgement::Unclear(_) => State::Unclear,
            };
            if new.rank() > state.rank() {
                state = new;
            }
        }
        state
    }

    /// What the pattern `*` says for interfaces that exist. Only systemd is known to understand it
    /// in every version. For other tools a good value is not relied on.
    fn state_of_every(&self, setting: Setting) -> State {
        match self.own_state(setting, Scope::Every) {
            State::Strong(_) if self.tool != Tool::SystemdSysctl => State::Unclear,
            state => state,
        }
    }

    /// What the lines say for `all` or `default`: their own line, otherwise the pattern `*`, unless
    /// they are excluded.
    fn state(&self, setting: Setting, scope: Scope<'_>) -> State {
        let state = self.own_state(setting, scope);
        let is_excluded = self.entries.all().iter().any(|entry| {
            entry.value.is_none() && entry.setting == setting && entry.scope.is_same(scope)
        });
        if state != State::Missing || is_excluded {
            state
        } else {
            self.state_of_every(setting)
        }
    }

    /// Whether a named interface has a good line of its own.
    fn has_strong_interface(&self, setting: Setting) -> bool {
        self.entries.all().iter().any(|entry| {
            entry.counts
                && entry.setting == setting
                && matches!(entry.scope, Scope::Named(_))
                && entry.value.is_some_and(|value| {
                    matches!(
                        judge(setting, value, &self.context),
                        Judgement::Fine | Judgement::Note
                    )
                })
        })
    }

    /// Whether a named interface is excluded from the pattern `*` and has no line of its own.
    fn has_excluded_interface(&self, setting: Setting) -> bool {
        let entries = self.entries.all();
        entries.iter().any(|entry| {
            entry.value.is_none()
                && entry.setting == setting
                && matches!(entry.scope, Scope::Named(_))
                && !entries
                    .iter()
                    .any(|other| other.value.is_some() && entry.has_same_target(other))
        })
    }

    /// Combines the value for `all` with that of an interface.
    fn combine(&self, rule: Rule, for_all: Protection, own: Protection) -> Protection {
        use Protection::{Strong, Unknown, Weak};
        match rule {
            Rule::BothWeak => match (for_all, own) {
                (Strong, _) | (_, Strong) => Strong,
                (Weak, Weak) => Weak,
                _ => Unknown,
            },
            Rule::EitherWeak => match (for_all, own) {
                (Weak, _) | (_, Weak) => Weak,
                (Strong, Strong) => Strong,
                _ => Unknown,
            },
            Rule::ByForwarding => {
                let with = self.combine(Rule::BothWeak, for_all, own);
                let without = self.combine(Rule::EitherWeak, for_all, own);
                match self.context.ipv4 {
                    Forwarding::On => with,
                    Forwarding::Off => without,
                    Forwarding::Unknown if with == without => with,
                    Forwarding::Unknown => Unknown,
                }
            }
            Rule::AllDecides => match (for_all, own) {
                (Weak, _) | (_, Weak) => Weak,
                (Strong, _) => Strong,
                _ => Unknown,
            },
            Rule::Undocumented => match (for_all, own) {
                (_, Weak) => Weak,
                (Weak, _) => Unknown,
                (_, own) => own,
            },
        }
    }

    /// Checks the value of a line that counts.
    fn check_entry(&mut self, index: usize) {
        let Some(entry) = self.entries.get(index).filter(|entry| entry.counts) else {
            return;
        };
        let Some(value) = entry.value else {
            return;
        };
        let setting = entry.setting;
        let judgement = judge(setting, value, &self.context);
        match judgement {
            Judgement::Unclear(problem) => {
                let severity = severity_if_unclear(setting, problem, &self.context);
                self.report(entry.at, severity, Kind::ValueUnclear(setting, problem));
                return;
            }
            Judgement::Note => self.report(entry.at, Severity::Info, Kind::Note(setting)),
            Judgement::Fine if setting == Setting::UnprivilegedUsernsClone => {
                self.report(entry.at, Severity::Low, Kind::DistributionOnly(setting));
            }
            Judgement::Fine | Judgement::Weak(_) => {}
        }
        if !matches!(setting, Setting::Sysrq | Setting::CorePattern)
            && parse_number(value).is_ok_and(|number| number.is_hex)
        {
            self.report(entry.at, Severity::Low, Kind::HexNumber(setting));
        }
        match (entry.scope, setting.rule(), judgement) {
            (Scope::Named(_), Some(rule), _) => self.check_named(&entry, rule, judgement),
            (Scope::Global, _, Judgement::Weak(severity)) => {
                self.report_weak(entry.at, setting, severity);
            }
            // `all`, `default` and `*` follow in `check_interfaces`.
            _ => {}
        }
    }

    /// Checks a line for a named interface against the value for `all`.
    fn check_named(&mut self, entry: &Entry<'_>, rule: Rule, judgement: Judgement) {
        let setting = entry.setting;
        let for_all = self.state(setting, Scope::All);
        let own = match judgement {
            Judgement::Weak(_) => Protection::Weak,
            Judgement::Fine | Judgement::Note => Protection::Strong,
            Judgement::Unclear(_) => Protection::Unknown,
        };
        let result = self.combine(rule, for_all.protection(), own);
        match (judgement, for_all, result) {
            (Judgement::Weak(_), _, Protection::Strong) => {
                self.report(entry.at, Severity::Info, Kind::NoEffect(setting));
            }
            (Judgement::Weak(severity), _, _) => self.report_weak(entry.at, setting, severity),
            // It looks like a protection, but the value for `all` undoes it.
            (_, State::Weak(_, severity), Protection::Weak) => {
                self.report(entry.at, severity, Kind::NoEffect(setting));
            }
            _ => {}
        }
    }

    /// Checks what the lines for `all`, `default` and `*` mean together.
    fn check_interfaces(&mut self, setting: Setting, rule: Rule) {
        let mut entries = self.entries.all().iter();
        let Some(first) = entries.find(|entry| entry.setting == setting && entry.value.is_some())
        else {
            return;
        };
        let first_at = first.at;

        let for_all = self.state(setting, Scope::All);
        let by_default = self.state(setting, Scope::Default);
        let every = match self.state_of_every(setting) {
            // The pattern does not reach every interface.
            State::Strong(_) if self.has_excluded_interface(setting) => State::Unclear,
            state => state,
        };
        let created_later = self.combine(rule, for_all.protection(), by_default.protection());
        let existing = self.combine(rule, for_all.protection(), every.protection());

        // With a good line for a named interface, a weak `all` can be intended: the others then
        // give `DefaultOnly` or `NotSettled`.
        let existing_without_own_line = if self.has_strong_interface(setting) {
            Protection::Strong
        } else {
            existing
        };

        // A weak line is reported unless the result is good in spite of it.
        let lines = [
            (for_all, created_later),
            (for_all, existing_without_own_line),
            (by_default, created_later),
            (every, existing),
        ];
        let weak_line = |&(state, result): &(State, Protection)| match state {
            State::Weak(index, severity) if result != Protection::Strong => Some((index, severity)),
            _ => None,
        };
        let mut is_weak = false;
        for (position, line) in lines.iter().enumerate() {
            let Some((index, severity)) = weak_line(line) else {
                continue;
            };
            is_weak = true;
            // `all` is listed twice, and the pattern `*` can stand behind all of them.
            let is_repeated = lines
                .iter()
                .take(position)
                .filter_map(weak_line)
                .any(|(earlier, _)| earlier == index);
            if is_repeated {
                continue;
            }
            if let Some(entry) = self.entries.get(index) {
                self.report_weak(entry.at, setting, severity);
            }
        }
        if is_weak || !self.context.can_be_weak(setting) {
            return;
        }

        // Not worse than the weakness that it may hide.
        let severity = worst_severity(setting, &self.context).min(Severity::Low);
        match (created_later, existing) {
            (Protection::Strong, Protection::Strong) => {}
            (Protection::Strong, _) => {
                let at = match by_default {
                    State::Strong(index) => self.entries.get(index).map(|entry| entry.at),
                    _ => None,
                };
                let at = at.unwrap_or(first_at);
                self.report(at, severity, Kind::DefaultOnly(setting));
            }
            _ => self.report(first_at, severity, Kind::NotSettled(setting)),
        }
    }

    /// Reports a line that changes `ip_forward` after settings for IPv4 interfaces.
    fn check_reset_by_forwarding(&mut self) {
        let entries = self.entries.all();
        let has_settings = |entries: &[Entry<'_>]| {
            entries.iter().any(|entry| {
                entry.value.is_some()
                    && entry.setting.is_ipv4_interface()
                    && entry.setting != Setting::Ipv4Forwarding
            })
        };
        let mut found = None;
        // The documented default is 0. `None` if the last value was unclear.
        let mut is_on = Some(false);
        for (index, entry) in entries.iter().enumerate() {
            let Some(value) = entry
                .value
                .filter(|_| entry.setting == Setting::IpForward)
            else {
                continue;
            };
            let new = parse_number(value).ok().map(|number| number.value != 0);
            if self.tool.is_procps() {
                // procps writes every line, also those that a later one replaces.
                let is_change = new.is_some() && new != is_on;
                is_on = new;
                if is_change && entries.get(..index).is_some_and(has_settings) {
                    found = Some((entry.at, Severity::Medium));
                    break;
                }
            } else if entry.counts && new == Some(true) && has_settings(entries) {
                // In which order the others write is not documented.
                found = Some((entry.at, Severity::Low));
                break;
            }
        }
        if let Some((at, severity)) = found {
            self.report(at, severity, Kind::ResetByForwarding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Protection::{Strong, Unknown, Weak};

    fn auditor(ipv4: Forwarding) -> Auditor<'static, fn(Finding)> {
        let mut context = Context::new(DeviceRole::Unknown);
        context.ipv4 = ipv4;
        Auditor {
            tool: Tool::ProcpsLoad,
            context,
            entries: Entries::new(),
            other_settings: 0,
            sink: |_| {},
        }
    }

    #[test]
    fn rules_for_all_and_an_interface() {
        let auditor = auditor(Forwarding::Unknown);
        for (for_all, own, both, either, decides, undocumented) in [
            (Weak, Weak, Weak, Weak, Weak, Weak),
            (Weak, Strong, Strong, Weak, Weak, Unknown),
            (Weak, Unknown, Unknown, Weak, Weak, Unknown),
            (Strong, Weak, Strong, Weak, Weak, Weak),
            (Strong, Strong, Strong, Strong, Strong, Strong),
            (Strong, Unknown, Strong, Unknown, Strong, Unknown),
            (Unknown, Weak, Unknown, Weak, Weak, Weak),
            (Unknown, Strong, Strong, Unknown, Unknown, Strong),
            (Unknown, Unknown, Unknown, Unknown, Unknown, Unknown),
        ] {
            let combine = |rule| auditor.combine(rule, for_all, own);
            assert_eq!(combine(Rule::BothWeak), both, "{for_all:?} {own:?}");
            assert_eq!(combine(Rule::EitherWeak), either, "{for_all:?} {own:?}");
            assert_eq!(combine(Rule::AllDecides), decides, "{for_all:?} {own:?}");
            assert_eq!(combine(Rule::Undocumented), undocumented, "{for_all:?} {own:?}");
        }
    }

    #[test]
    fn redirects_depend_on_forwarding() {
        let combine = |ipv4, for_all, own| {
            auditor(ipv4).combine(Rule::ByForwarding, for_all, own)
        };
        assert_eq!(combine(Forwarding::On, Strong, Weak), Strong);
        assert_eq!(combine(Forwarding::Off, Strong, Weak), Weak);
        assert_eq!(combine(Forwarding::Unknown, Strong, Weak), Unknown);
        assert_eq!(combine(Forwarding::Unknown, Strong, Strong), Strong);
        assert_eq!(combine(Forwarding::Unknown, Weak, Weak), Weak);
    }
}
